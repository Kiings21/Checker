package main

import (
	"encoding/binary"
	"fmt"
	"nova/source/internal/catalog"
	"os"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
)

// regItem is one remembered launchRecord, installation or file name read from the
// registry. Nothing here proves that a program was used in the game.
type regItem struct {
	AssistLayout                bool // Validated modern UserAssist length for a historical join.
	Source, Path, Name, Company string
	When                        time.Time
	Count                       int
	Dated                       bool // When comes from the registry and may be filtered by period
}

// regDriver is a service entry of kernel or file-system driver type.
type regDriver struct {
	Name, Image string
	Type, Start uint64
	Written     time.Time
}

// regStats counts how many entries each store gave. Missing sources are not evidence of cleaning.
type regStats struct {
	UARead, MUIRead, PCARead bool

	MUI, UserAssist, BAM, Layers, PCA, Installed, Services int
	BAMReadable                                            bool
	InstallAge                                             time.Duration
}

// https://github.com/libyal/winreg-kb/blob/main/docs/sources/explorer-keys/User-assist.md
// Preserve the legacy projection while allowing only the documented
// full layout to support a new historical join.
func (it *regItem) assistData(b []byte) {
	if len(b) < 68 {
		return
	}
	it.Count = int(binary.LittleEndian.Uint32(b[4:]))
	it.When = fileTime(b[60:68])
	it.AssistLayout = len(b) == 72
}
func rot13(s string) string {
	b := []byte(s)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z':
			b[i] = 'a' + (c-'a'+13)%26
		case c >= 'A' && c <= 'Z':
			b[i] = 'A' + (c-'A'+13)%26
		}
	}
	return string(b)
}

// fileTime converts eight little-endian FILETIME bytes. Zero or absurd values give a zero time.
func fileTime(b []byte) time.Time {
	if len(b) < 8 {
		return time.Time{}
	}
	v := binary.LittleEndian.Uint64(b)
	if v == 0 {
		return time.Time{}
	}
	sec := int64(v/10000000) - 11644473600
	if sec < 946684800 || sec > time.Now().Add(48*time.Hour).Unix() {
		return time.Time{}
	}
	return time.Unix(sec, int64(v%10000000)*100).UTC()
}

// utf16Strings extracts printable UTF-16LE runs of at least min characters. It is
// used for shell item lists, which hold file names without a documented length.
func utf16Strings(b []byte, min int) []string {
	seen := map[string]bool{}
	var out []string
	for parity := 0; parity < 2; parity++ {
		var run []uint16
		flush := func() {
			if len(run) >= min {
				v := string(utf16.Decode(run))
				if !seen[v] {
					seen[v] = true
					out = append(out, v)
				}
			}
			run = run[:0]
		}
		for i := parity; i+1 < len(b); i += 2 {
			c := binary.LittleEndian.Uint16(b[i:])
			if c >= 0x20 && c != 0x7f && !(c >= 0xd800 && c <= 0xdfff) {
				run = append(run, c)
				continue
			}
			flush()
		}
		flush()
	}
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}

func lowerPath(p string) string { return strings.ToLower(strings.ReplaceAll(p, "/", "\\")) }

func drivePath(p string) bool {
	return len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/')
}

func systemPath(p string) bool {
	l := lowerPath(p)
	for _, v := range []string{":\\windows\\", ":\\program files\\", ":\\program files (x86)\\"} {
		if strings.Contains(l, v) {
			return true
		}
	}
	return false
}

// userArea reports a location where a regular user, and so a cheat loader, can write.
func userArea(p string) bool {
	l := lowerPath(p)
	for _, v := range []string{"\\users\\", "\\appdata\\", "\\temp\\", "\\downloads\\", "\\desktop\\", "\\programdata\\", "\\$recycle.bin\\", "\\documents\\"} {
		if strings.Contains(l, v) {
			return !systemPath(p)
		}
	}
	return false
}

func (s *Scan) terms() map[string]catalog.Entry {
	set := s.rules.Keywords
	if len(set) == 0 {
		set = catalog.Builtin.Keywords
	}
	if s.keywordKeys == nil {
		keys := make([]string, 0, len(set))
		for k := range set {
			if s.req.Mode == "dma" {
				switch k {
				case "pcileech", "leechcore", "memprocfs", "openfpgaloader", "vivado", "kmbox":
				default:
					continue
				}
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)
		s.keywordKeys = keys
	}
	return set
}

// keywordHit returns the first catalog keyword contained in the text. Keys are
// walked in sorted order so a report does not change between runs.
func (s *Scan) keywordHit(text string) (string, catalog.Entry, bool) {
	l := strings.ToLower(text)
	if l == "" {
		return "", catalog.Entry{}, false
	}
	set := s.terms()
	for _, k := range s.keywordKeys {
		if strings.Contains(l, k) {
			return k, set[k], true
		}
	}
	return s.compound(l)
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func shortList(list []string, n int) string {
	if len(list) <= n {
		return strings.Join(list, ", ")
	}
	return strings.Join(list[:n], ", ") + fmt.Sprintf(" и ещё %d", len(list)-n)
}

// regTraces turns remembered launches into evidence. A keyword hit is a review
// item only with corroboration. Missing files are reported in aggregate, because deleting an installer is normal.
func (s *Scan) regTraces(items []regItem) {
	days := s.req.Days
	if days <= 0 {
		days = 30
	}
	cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	gone := map[string]bool{}
	miss := 0
	hits := 0
	for _, it := range items {
		if s.ctx != nil && s.ctx.Err() != nil {
			return
		}
		if it.Dated && !it.When.IsZero() && it.When.Before(cutoff) {
			continue
		}
		if s.req.Mode == "dma" {
			name := strings.ToLower(it.Name + " " + it.Company)
			if strings.Contains(name, "ftdi") && strings.Contains(name, "d3xx") {
				s.hw(time.Time{}, "Реестр · программы", "Компонент FTDI D3XX", "Возможна работа с USB-оборудованием", "info")
			}
		}
		text := basename(it.Path) + " " + basename(it.Name) + " " + it.Company
		if it.Path == "" && it.Source == "UserAssist" && programArtifact(it.Name) {
			it.Path = it.Name
		}
		if it.Dated && !it.When.IsZero() && strings.HasSuffix(strings.ToLower(it.Path), ".exe") {
			s.starts = append(s.starts, launchRecord{it.When, it.Path, it.Source, "", 0})
		}
		exists := false
		if s.req.Mode != "dma" && programArtifact(it.Path) && fixedPath(it.Path) {
			if _, e := os.Stat(it.Path); e == nil {
				exists = true
			} else if os.IsNotExist(e) && userArea(it.Path) {
				if s.missing == nil {
					s.missing = map[string]bool{}
				}
				s.missing[lowerPath(it.Path)] = true
			}
		}
		if s.ctx != nil && exists && strings.HasSuffix(strings.ToLower(it.Path), ".exe") && !systemPath(it.Path) {
			// Content hashing feeds the signed catalog even when the name is harmless.
			if _, ok := s.file(it.Path, "Реестр · "+it.Source); !ok {
				miss++
			}
		}
		if key, rule, ok := s.keywordHit(text); ok {
			hits++
			state := "файл доступен"
			if it.Path == "" {
				state = "только имя в списке"
			} else if !exists {
				state = "файл не проверен или недоступен"
			}
			fact := rule.Name + " · «" + key + "» · " + basename(firstNonEmpty(it.Path, it.Name))
			if strings.HasPrefix(it.Source, "Недавние") || it.Source == "Установленные программы" || it.Path == "" {
				fact = rule.Name + " · «" + key + "»"
			}
			if it.Count > 0 {
				fact += fmt.Sprintf(" · счётчик %d", it.Count)
			}
			fact += " · " + state + " · " + rule.Reference
			if it.When.IsZero() {
				fact += " · время записи неизвестно, указано время проверки"
			}
			s.add(Evidence{Time: stamp(it.When), Source: "Реестр · " + it.Source, Title: "Совпадение с ключевым словом", Fact: fact, Alternative: "Совпадение идёт по подстроке: возможны программа или сайт с похожим названием, архив или тестовая сборка. Запись не доказывает использование в игре.", Kind: "info"})
			continue
		}
		if it.Path != "" && !exists && userArea(it.Path) && strings.HasSuffix(strings.ToLower(it.Path), ".exe") && fixedPath(it.Path) {
			gone[lowerPath(it.Path)] = true
		}
	}
	if miss > 0 {
		s.extra("Хеши файлов из реестра", fmt.Sprintf("Пропущено %d записей из-за недоступности или лимита", miss), false)
	}
	if len(gone) >= 5 {

		s.add(Evidence{Time: "", Source: "Реестр · следы запусков", Title: "Недоступные пути программ в реестре", Fact: fmt.Sprintf("Записей %d", len(gone)), Alternative: "Установщики и портативные программы часто удаляют. Много таких записей сразу заслуживает сопоставления с журналами и загрузками.", Kind: "info"})
	}
	s.extra("Совпадения по реестру", fmt.Sprintf("Просмотрено %d записей · совпало с ключевыми словами %d", len(items), hits), len(items) > 0)
}

func firstNonEmpty(v ...string) string {
	for _, x := range v {
		if x != "" {
			return x
		}
	}
	return ""
}

// Only readable stores participate in gap reporting.
func (s *Scan) regGaps(st regStats) {
	if st.InstallAge < 7*24*time.Hour {
		if st.InstallAge > 0 {
			s.add(Evidence{Time: "", Source: "Реестр · установка Windows", Title: "Система установлена недавно", Fact: fmt.Sprintf("Возраст установки около %d дн.", int(st.InstallAge.Hours()/24)), Alternative: "Переустановка обычна. Отсутствие истории после неё не странно, но удаляет прежние следы.", Kind: "info"})
		}
		return
	}
	empty := []string{}
	if st.UARead && st.UserAssist == 0 {
		empty = append(empty, "UserAssist")
	}
	if st.MUIRead && st.MUI < 3 {
		empty = append(empty, "MUICache")
	}
	if st.BAMReadable && st.BAM == 0 {
		empty = append(empty, "BAM")
	}
	if st.PCARead && st.PCA == 0 {
		empty = append(empty, "PCA")
	}
	if len(empty) >= 3 {
		s.r.Limited = true
		s.add(Evidence{Time: "", Tag: "cleanup", Source: "Реестр · история запусков", Title: "Хранилища следов запуска пусты", Fact: fmt.Sprintf("Пусто или почти пусто: %s · возраст установки около %d дн.", strings.Join(empty, ", "), int(st.InstallAge.Hours()/24)), Alternative: "Очистка приватности, чистильщики, сброс профиля и корпоративные политики дают тот же эффект. Сравните с журналами событий и датой установки.", Kind: "info"})
	} else if len(empty) > 0 {
		s.add(Evidence{Time: "", Tag: "cleanup", Source: "Реестр · история запусков", Title: "Часть хранилищ следов пуста", Fact: strings.Join(empty, ", "), Alternative: "Параметры приватности и обычная чистка диска.", Kind: "info"})
	}
}

func driverFile(image, windir string) string {
	p := strings.TrimSpace(strings.Trim(image, "\""))
	if i := strings.Index(strings.ToLower(p), ".sys"); i >= 0 {
		p = p[:i+4]
	}
	l := strings.ToLower(p)
	switch {
	case strings.HasPrefix(l, "\\??\\"):
		p = p[4:]
	case strings.HasPrefix(l, "\\systemroot\\"):
		p = windir + p[11:]
	case strings.HasPrefix(l, "system32\\"):
		p = windir + "\\" + p
	}
	return p
}

// driverTraces checks driver services against known vulnerable drivers and
// against location and file presence. A service without its file is common
// after a loader that mapped a vulnerable driver and removed it.
func (s *Scan) driverTraces(list []regDriver, windir string) {
	drivers := s.rules.Drivers
	if len(drivers) == 0 {
		drivers = catalog.Builtin.Drivers
	}
	days := s.req.Days
	if days <= 0 {
		days = 30
	}
	recent := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	hits, odd, verified, miss := 0, 0, 0, 0
	for _, d := range list {
		path := driverFile(d.Image, windir)
		base := strings.ToLower(basename(path))
		present := false
		if fixedPath(path) {
			_, err := os.Stat(path)
			present = err == nil
		}
		if s.ctx != nil && s.ctx.Err() != nil {
			return
		}
		if len(s.rules.Tools) > 0 && present && strings.HasSuffix(base, ".sys") {
			if _, ok := s.file(path, "Драйвер на диске"); ok {
				verified++
			} else {
				miss++
			}
		}
		when := stamp(d.Written)
		if rule, ok := drivers[base]; ok {
			hits++
			k := "info"
			if s.req.Mode != "dma" && userArea(path) && d.Written.After(recent) && !d.Written.After(time.Now()) {
				k = "review"
			}
			state := "файл не проверен или отсутствует"
			if present {
				state = "файл на месте"
			}
			s.add(Evidence{Time: when, Source: "Реестр · службы", Title: "Имя драйвера из списка наблюдения", Fact: fmt.Sprintf("%s · служба %s · %s · запуск %d · %s", rule.Name, d.Name, state, d.Start, rule.Reference), Alternative: "Такие драйверы ставят легитимные утилиты производителей. Опасна загрузка при чужой программе, а не сам файл.", Kind: k})
			continue
		}
		if k, rule, ok := s.keywordHit(d.Name + " " + path); ok {
			odd++
			s.add(Evidence{Time: when, Source: "Реестр · службы", Title: "Служба совпала с ключевым словом", Fact: rule.Name + " · «" + k + "» · " + d.Name + " · " + base, Alternative: "Совпадение по подстроке. Проверьте происхождение драйвера.", Kind: "info"})
			continue
		}
		if d.Type == 1 && path != "" {
			switch {
			case userArea(path):
				odd++
				s.add(Evidence{Time: when, Source: "Реестр · службы", Title: "Драйвер запускается из пользовательской папки", Fact: d.Name + " · " + base, Alternative: "Игровые античиты и утилиты разработчика тоже ставят драйверы, но редко из профиля пользователя.", Kind: "info"})
			case !present && d.Written.After(recent) && d.Start == 3:
				odd++
				s.add(Evidence{Time: when, Source: "Реестр · службы", Title: "Запись службы менялась, файл недоступен", Fact: d.Name + " · " + base, Alternative: "Бывает после удаления программы. Совпадение с другими признаками усиливает подозрение.", Kind: "info"})
			}
		}
	}
	if len(s.rules.Tools) > 0 {
		s.extra("Сверка драйверов по SHA-256", fmt.Sprintf("Файлов %d · пропусков %d", verified, miss), verified > 0 && miss == 0)
	}
	s.extra("Драйверы в реестре", fmt.Sprintf("Служб-драйверов %d · совпадений имени %d · необычных %d", len(list), hits, odd), len(list) > 0)
}
