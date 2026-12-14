package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

func basename(p string) string { return filepath.Base(strings.ReplaceAll(p, "\\", "/")) }
func (s *Scan) defender(events []Event) {
	for _, v := range events {
		if v.File == "" || v.Channel == "" || v.ID != 1116 {
			continue
		}
		link := ""
		k := "info"
		for _, x := range s.targetEvents {
			if x.ID == 7 && isGame(x.Image) && strings.EqualFold(v.File, x.Module) && near(v.When, x.When, 15*time.Minute) {
				link = fmt.Sprintf(" · загрузка по тому же пути в игру, Sysmon №%d", x.Record)
				k = "review"
				break
			}
		}
		if link == "" {
			for path := range s.moduleIndex {
				if strings.HasPrefix(path, strings.ToLower(v.File)+"|") {
					link = " · совпал путь модуля в снимке"
					break
				}
			}
		}
		if link == "" && !gameFamily(v.Channel) {
			continue
		}
		s.add(Evidence{v.When, fmt.Sprintf("Microsoft Defender · 1116 №%d", v.Record), "Событие антивируса · " + v.Channel, basename(v.File) + link, "Возможна другая игра или карантин. Совпадение пути не подтверждает идентичность файлов.", k})
	}
}
func gameFamily(n string) bool {
	n = strings.ToLower(n)
	return strings.Contains(n, "gamehack") || strings.Contains(n, "gamecheat") || strings.Contains(n, "cheattool")
}
func (s *Scan) fileLinks() {
	// Link a relocated file to a historic load by content, not by its basename.
	index := map[string]Event{}
	for _, v := range s.targetEvents {
		if v.ID == 7 && isGame(v.Image) && v.Hash != "" {
			index[v.Hash] = v
		}
	}
	linked := 0
	for p, hash := range s.files {
		v, ok := index[hash]
		if !ok || s.trusted(hash) || strings.EqualFold(p, v.Module) {
			continue
		}
		linked++
		if linked <= 20 {
			s.add(Evidence{v.When, fmt.Sprintf("Sysmon 7 №%d + диск", v.Record), "Копия ранее загруженного модуля", basename(v.Module) + " → " + basename(p) + " · SHA-256 " + hash, "Совпадает содержимое. Копии библиотек могут быть штатными.", "info"})
		}
	}
	s.extra("Сверка с историей загрузки", fmt.Sprintf("Уникальных хешей в журнале %d · копий %d", len(index), linked), len(index) > 0)
}
func (s *Scan) chain(events []Event) {
	// Events from the same process pair are considered together in chronological order.
	sorted := append([]Event(nil), events...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Record < sorted[j].Record })
	sources := map[string]Event{}
	access := map[string]Event{}
	missing := map[string]Event{}
	altered := map[string][]Event{}
	for _, v := range sorted {
		if v.ID == 25 && isGame(v.Image) {
			altered[v.Guid] = append(altered[v.Guid], v)
		}
		if (v.ID == 23 || v.ID == 26) && v.Hash != "" {
			missing[v.Hash] = v
		}
	}
	for _, v := range sorted {
		if v.ID == 1 && v.Guid != "" {
			sources[v.Guid] = v
			continue
		}
		if !isGame(v.Target) || v.Guid == "" || v.TargetGuid == "" || v.Guid == v.TargetGuid {
			continue
		}
		key := v.Guid + ":" + v.TargetGuid
		if v.ID == 10 {
			mask, _ := strconv.ParseUint(v.Access, 0, 32)
			if mask&0x28 == 0x28 {
				access[key] = v
			}
		}
		if v.ID != 8 {
			continue
		}
		x, ok := access[key]
		if !ok || !near(x.When, v.When, 2*time.Minute) || !strings.EqualFold(x.Target, v.Target) || !strings.EqualFold(x.Image, v.Image) {
			continue
		}
		a, b := parseTime(x.When), parseTime(v.When)
		if a.After(b) {
			continue
		}
		src := sources[v.Guid]
		trusted := s.trusted(src.Hash)
		kind := "info"
		why := ""
		if trusted {
			why = " · доверенная сборка"
		}
		if z, ok := missing[src.Hash]; ok && z.Record > v.Record && !parseTime(z.When).Before(b) && near(v.When, z.When, time.Hour) && strings.EqualFold(src.Image, z.File) && strings.EqualFold(src.Image, v.Image) && !trusted {
			kind = "review"
			why = fmt.Sprintf(" · удаление №%d · SHA-256 %s", z.Record, src.Hash)
		}
		if !trusted && s.memoryLink(v) {
			kind = "review"
			why += " · частный PE в том же процессе в пределах 30 с"
		}
		if !trusted && s.activeSources[strings.ToLower(v.Image)] {
			kind = "review"
			why += " · файл по пути из PCA недоступен"
		}
		for _, m := range altered[v.TargetGuid] {
			if m.ID == 25 && m.Guid == v.TargetGuid && near(m.When, v.When, time.Minute) && !trusted {
				kind = "review"
				why += fmt.Sprintf(" · изменение образа №%d", m.Record)
				break
			}
		}
		s.add(Evidence{v.When, fmt.Sprintf("Sysmon 8 №%d + 10 №%d", v.Record, x.Record), "Доступ с записью и удалённый поток", basename(v.Image) + " · " + v.Guid + " → " + v.TargetGuid + why, "Оверлей, отладчик или средство защиты. Сопоставьте источник со сборкой и временем сеанса.", kind})
	}
}
func parseTime(v string) time.Time { x, _ := time.Parse(time.RFC3339, v); return x }

// Compare stable PE fields of the mapped image and disk. No process bytes are persisted.
func imageID(b []byte) string {
	if !validPE(b) {
		return ""
	}
	p := int(binary.LittleEndian.Uint32(b[60:]))
	if p+88 > len(b) {
		return ""
	}
	h := sha256.New()
	h.Write(b[p+4 : p+12])
	h.Write(b[p+20 : p+26])
	h.Write(b[p+40 : p+44])
	h.Write(b[p+80 : p+88])
	return hex.EncodeToString(h.Sum(nil))
}

type fileInput struct {
	path string
	info os.FileInfo
}
type fileResult struct {
	info             os.FileInfo
	path, hash, code string
	retry            bool
	size             int64
}

func readCandidate(ctx context.Context, in fileInput) fileResult {
	out := fileResult{path: in.path}
	for i := 0; i < 2; i++ {
		if i == 1 {
			out.retry = true
			select {
			case <-ctx.Done():
				return out
			case <-time.After(60 * time.Millisecond):
			}
		}
		f, e := os.Open(in.path)
		if e != nil {
			continue
		}
		st, e := f.Stat()
		if e != nil || !os.SameFile(in.info, st) || st.Size() != in.info.Size() {
			f.Close()
			return out
		}
		h := sha256.New()
		buf := make([]byte, 128<<10)
		var n int64
		for n < st.Size() && ctx.Err() == nil {
			b, err := f.Read(buf)
			n += int64(b)
			h.Write(buf[:b])
			if err != nil {
				break
			}
		}
		if n != st.Size() || ctx.Err() != nil {
			f.Close()
			continue
		}
		code := codeHash(f, n)
		end, e := f.Stat()
		f.Close()
		if e != nil || !end.ModTime().Equal(st.ModTime()) || end.Size() != n {
			continue
		}
		out.info = st
		out.size = n
		out.hash = hex.EncodeToString(h.Sum(nil))
		out.code = code
		return out
	}
	return out
}
func (s *Scan) batch(list []fileInput) {
	index := map[string]Module{}
	for i := len(s.old) - 1; i >= 0; i-- {
		for _, m := range s.old[i].Modules {
			if near(m.Last, s.r.Start, time.Duration(s.req.Days)*24*time.Hour) {
				index[m.Code] = m
			}
		}
	}
	for _, m := range s.r.Modules {
		index[m.Code] = m
	}
	jobs := make(chan fileInput)
	done := make(chan fileResult, 4)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for item := range jobs {
				done <- readCandidate(s.ctx, item)
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, v := range list {
			select {
			case jobs <- v:
			case <-s.ctx.Done():
				return
			}
		}
	}()
	go func() { wg.Wait(); close(done) }()
	if s.files == nil {
		s.files = map[string]string{}
	}
	n, failed := 0, 0
	for r := range done {
		n++
		if r.retry {
			s.r.Stats.Retried++
		}
		if r.hash == "" {
			failed++
			continue
		}
		s.r.Stats.Files++
		s.r.Stats.Bytes += r.size
		s.files[r.path] = r.hash
		if s.meta == nil {
			s.meta = map[string]os.FileInfo{}
			s.codes = map[string]string{}
		}
		s.meta[r.path] = r.info
		s.codes[r.path] = r.code
		s.compareDownload(r, index)
		s.match(r.hash, "Загрузки", "", "Файл на диске", basename(r.path), false)
		if r.code != "" {
			s.r.Stats.Executables++
			if rule, ok := s.rules.Code[r.code]; ok && !s.trusted(r.hash) {
				s.add(Evidence{"", "Загрузки", "Совпали исполняемые секции · " + rule.Name, basename(r.path) + " · код " + r.code + " · " + rule.Reference, "Код может быть общим у разных программ.", "review"})
			}
		}
		if n%25 == 0 {
			s.step(fmt.Sprintf("Образы PE · %d из %d", n, len(list)), 91+n*6/len(list))
		}
	}
	s.extra("Хеширование загрузок", fmt.Sprintf("Образов %d · ошибок %d", n, failed), failed == 0 && n == len(list))
}
func (s *Scan) deepFolder(root string) {
	var list []fileInput
	faults, visited := 0, 0
	budget := int64(4<<30) - s.bytes
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, e error) error {
		if s.ctx.Err() != nil {
			return s.ctx.Err()
		}
		if e != nil {
			faults++
			return nil
		}
		visited++
		if visited > 12000 || len(list) >= 2000 {
			return fmt.Errorf("лимит")
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		if _, ok := s.files[p]; ok {
			// Paths already hashed in other sources are still eligible for correlation.
			if _, module := s.moduleIndex[strings.ToLower(p)+"|"+s.files[p]]; !module && s.codes[p] != "" && s.meta[p] != nil && s.meta[p].Size() <= budget {
				budget -= s.meta[p].Size()
				list = append(list, fileInput{p, s.meta[p]})
			}
			return nil
		}
		i, e := d.Info()
		if e != nil {
			faults++
			return nil
		}
		if i.Size() < 128 {
			return nil
		}
		if i.Size() > 512<<20 || i.Size() > budget {
			faults++
			return nil
		}
		f, e := os.Open(p)
		if e != nil {
			faults++
			return nil
		}
		var magic [2]byte
		_, e = io.ReadFull(f, magic[:])
		f.Close()
		if e != nil {
			faults++
			return nil
		}
		if string(magic[:]) != "MZ" {
			return nil
		}
		list = append(list, fileInput{p, i})
		budget -= i.Size()
		return nil
	})
	s.extra("Папка загрузок", fmt.Sprintf("Объектов %d · кандидатов PE %d · пропусков %d", visited, len(list), faults), err == nil && faults == 0)
	s.batch(list)
}

// Demand a temporally linked target PID before combining a memory observation with access events.
func (s *Scan) memoryLink(v Event) bool {
	if v.PID == "" || len(s.private[v.PID]) == 0 {
		return false
	}
	at, e := time.Parse(time.RFC3339, v.When)
	if e != nil {
		return false
	}
	for _, seen := range s.private[v.PID] {
		if !seen.Before(at) && seen.Sub(at) <= 30*time.Second {
			return true
		}
	}
	return false
}

// Compare downloads to the current or a consented, saved session even without Sysmon.
func (s *Scan) compareDownload(r fileResult, index map[string]Module) {
	if r.code == "" || s.trusted(r.hash) {
		return
	}
	m, ok := index[r.code]
	if !ok || s.trusted(m.Hash) {
		return
	}
	title := "Загрузка с тем же исполняемым кодом"
	if m.Hash == r.hash {
		title = "В загрузках есть копия игрового модуля"
	}
	s.add(Evidence{m.Last, "Снимок игры + загрузки", title, m.Name + " · " + basename(r.path) + " · код " + r.code + " · файл " + r.hash, "Копии модификаций, библиотек и установочных пакетов допустимы. Нужна проверка происхождения.", "info"})
}
