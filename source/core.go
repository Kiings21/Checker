package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"nova/internal/catalog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	green  = "Признаки не обнаружены"
	yellow = "Средняя подозрительность. Требуется ручная проверка"
	red    = "Подтверждено обнаружение чита"
)

type Request struct {
	Analyze, Archives, Journal        bool
	Baseline                          string
	Inputs                            []Selected
	Mode                              string
	Consent, Save, Watch, MailConsent bool
	Email                             string
	Days                              int
	Cross                             bool
	After, Deep                       bool
	FirmwareHash                      string
}
type Evidence struct{ Time, Source, Title, Fact, Alternative, Kind string }
type Source struct {
	Name, Detail string
	OK, Optional bool
}
type Device struct {
	Name, Class, Service, Driver, Firmware, ID, Compatible, Location, Status, Fingerprint string
	Provider, Signer, Signed, Remapping, FirmwareDate, Bus, Problem, Parent, Profile      string
	Partial                                                                               bool
}
type Module struct {
	Name, Hash, Code, First, Last, Signature, Signer string
	Samples                                          int
}
type Stats struct{ Files, Bytes, Regions, Headers, Snapshots, Events, Retried, Executables, Signatures, Trusted int64 }
type Report struct {
	Cases        []Case
	Runs         []GameRun
	Board        string
	Session      *Session
	Build        string
	Stats        Stats
	Modules      []Module
	FirmwareHash string

	ID, Mode, Start, End, Status, Email, Scope, Publisher string
	Version                                               int
	Complete, Cancelled                                   bool
	Sources                                               []Source
	Evidence                                              []Evidence
	Devices                                               []Device
	Log                                                   []string
}
type Scan struct {
	previousBoard string
	cases         map[string]*Case
	frames        map[string]moduleFrame
	meta          map[string]os.FileInfo
	codes         map[string]string
	moduleIndex   map[string]int
	old           []Report
	private       map[string][]time.Time
	targetEvents  []Event
	starts        []launchRecord
	downloads     map[string]download
	keywordKeys   []string
	livePID       string
	liveStart     time.Time
	liveName      string
	activeSources map[string]bool
	stopWatch     chan struct{}
	ctx           context.Context
	req           Request
	r             Report
	rules         catalog.Rules
	notify        func(string, int)
	seen          map[string]bool
	previous      []Device
	files         map[string]string
	checked       int
	bytes         int64
}

func now() string { return time.Now().UTC().Format(time.RFC3339) }
func (s *Scan) step(m string, p int) {
	s.r.Log = append(s.r.Log, now()+"  "+m)
	if s.notify != nil {
		s.notify(m, p)
	}
}
func (s *Scan) source(n, d string, ok bool) {
	s.r.Sources = append(s.r.Sources, Source{Name: n, Detail: d, OK: ok})
}
func (s *Scan) extra(n, d string, ok bool) {
	s.r.Sources = append(s.r.Sources, Source{Name: n, Detail: d, OK: ok, Optional: true})
}
func (s *Scan) add(e Evidence) {
	if e.Time == "" {
		e.Time = now()
	}
	if s.seen == nil {
		s.seen = map[string]bool{}
	}
	key := e.Kind + "|" + e.Source + "|" + e.Title + "|" + e.Fact
	if s.seen[key] {
		return
	}
	s.seen[key] = true
	if len(s.r.Evidence) >= 500 {
		if e.Kind != "info" {
			for i, existing := range s.r.Evidence {
				if existing.Kind == "info" || (e.Kind == "confirmed" && existing.Kind != "confirmed") {
					s.r.Evidence[i] = e
					break
				}
			}
		}
		if !s.seen["limit"] {
			s.source("Лимит отчёта", "Более 500 наблюдений", false)
			s.seen["limit"] = true
		}
		return
	}
	s.r.Evidence = append(s.r.Evidence, e)
}
func (r *Report) finish(cancel bool) {
	r.Cancelled = cancel
	r.End = now()
	r.Build = "3.0.0"
	sort.SliceStable(r.Evidence, func(i, j int) bool { return parseTime(r.Evidence[i].Time).Before(parseTime(r.Evidence[j].Time)) })
	required := 0
	r.Complete = !cancel
	for _, v := range r.Sources {
		if !v.Optional {
			required++
			r.Complete = r.Complete && v.OK
		}
	}
	r.Complete = r.Complete && required > 0
	r.Status = ""
	if r.Complete {
		r.Status = green
	}
	for _, v := range r.Evidence {
		if v.Kind == "confirmed" {
			r.Status = red
			return
		}
		if v.Kind == "review" {
			r.Status = yellow
		}
	}
}
func (s *Scan) match(hash, src, at, stage, detail string, inGame bool) {
	if item, ok := s.rules.Tools[hash]; ok && !s.trusted(hash) {
		s.add(Evidence{at, src, stage + " · " + item.Name, detail + " · " + hash + " · " + item.Reference, "Проверьте назначение инструмента. Совпадение не доказывает участие в игре.", "review"})
	}
	rule, ok := s.rules.Files[hash]
	if !ok {
		return
	}
	k := "review"
	if inGame && s.r.Publisher != "" {
		k = "confirmed"
	}
	s.add(Evidence{at, src, stage + " · " + rule.Name, detail + " · SHA-256 " + hash + " · " + rule.Reference, "Проверьте происхождение сигнатуры, сеанс, подлинность журнала и назначение файла. Загрузка модуля не доказывает применение функции.", k})
}
func isGame(path string) bool {
	n := strings.ToLower(filepath.Base(strings.ReplaceAll(path, "\\", "/")))
	return n == "gta5.exe" || n == "ragemp_v.exe" || n == "ragemp.exe"
}
func validPE(b []byte) bool {
	if len(b) < 128 || string(b[:2]) != "MZ" {
		return false
	}
	n := int(binary.LittleEndian.Uint32(b[60:]))
	if n < 64 || n > len(b)-26 || string(b[n:n+4]) != "PE\x00\x00" {
		return false
	}
	m := binary.LittleEndian.Uint16(b[n+4:])
	sec := binary.LittleEndian.Uint16(b[n+6:])
	magic := binary.LittleEndian.Uint16(b[n+24:])
	return sec > 0 && sec <= 96 && ((m == 0x8664 && magic == 0x20b) || (m == 0x14c && magic == 0x10b))
}
func (s *Scan) file(path, origin string) (string, bool) {
	if s.files == nil {
		s.files = map[string]string{}
	}
	info, e := os.Lstat(path)
	if s.meta == nil {
		s.meta = map[string]os.FileInfo{}
		s.codes = map[string]string{}
	}
	if old, ok := s.meta[path]; ok && e == nil && os.SameFile(info, old) && info.Size() == old.Size() && info.ModTime().Equal(old.ModTime()) {
		return s.files[path], true
	}
	if e != nil || !info.Mode().IsRegular() || info.Size() > 512<<20 || s.bytes+info.Size() > 4<<30 || s.checked >= 5000 {
		return "", false
	}
	f, e := os.Open(path)
	if e != nil {
		return "", false
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 128*1024)
	var total int64
	for {
		if s.ctx.Err() != nil {
			return "", false
		}
		n, e := f.Read(buf)
		total += int64(n)
		if total > info.Size() {
			return "", false
		}
		h.Write(buf[:n])
		if e == io.EOF {
			break
		}
		if e != nil {
			return "", false
		}
	}
	i, e := f.Stat()
	if e != nil || !os.SameFile(info, i) || !info.ModTime().Equal(i.ModTime()) || total != info.Size() {
		return "", false
	}
	sum := hex.EncodeToString(h.Sum(nil))
	s.files[path] = sum
	s.meta[path] = i
	s.codes[path] = codeHash(f, total)
	if code := s.codes[path]; code != "" {
		s.r.Stats.Executables++
		if rule, ok := s.rules.Code[code]; ok && !s.trusted(sum) {
			s.add(Evidence{"", origin, "Совпали исполняемые секции · " + rule.Name, filepath.Base(path) + " · код " + code + " · файл " + sum + " · " + rule.Reference, "Совместное использование библиотеки или одинаковые сборки. Запуск не доказан.", "review"})
		}
	}
	s.r.Stats.Files++
	s.r.Stats.Bytes += total
	s.checked++
	s.bytes += total
	s.match(sum, origin, "", "Файл на диске", filepath.Base(path), false)
	return sum, true
}
func (s *Scan) folder(root string) {
	fails, count := 0, 0
	e := filepath.WalkDir(root, func(p string, d os.DirEntry, e error) error {
		if s.ctx.Err() != nil {
			return s.ctx.Err()
		}
		if e != nil {
			fails++
			return nil
		}
		count++
		if count > 12000 {
			return fmt.Errorf("лимит")
		}
		if d.IsDir() {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			fails++
			return nil
		}
		if _, ok := s.file(p, "Загрузки"); !ok {
			fails++
		}
		return nil
	})
	s.extra("Папка загрузок", fmt.Sprintf("Объектов просмотрено %d · пропущено %d · предел 12 000 объектов и 4 ГиБ суммарно", count, fails), e == nil && fails == 0)
}
func fingerprint(d Device) string {
	fields := []string{d.ID, d.Compatible, d.Class, d.Service, d.Firmware}
	for i, v := range fields {
		fields[i] = strings.ToUpper(strings.TrimSpace(v))
	}
	return catalog.Digest([]byte(strings.Join(fields, "\x00")))
}
func (s *Scan) hardware(list []Device) {
	partial, firm := 0, 0
	for _, d := range list {
		d.Fingerprint = fingerprint(d)
		s.deviceSignals(&d)
		s.dmaSignals(d)
		if d.Partial || d.ID == "" || d.Compatible == "" {
			partial++
		}
		if d.Firmware != "" {
			firm++
		}
		s.r.Devices = append(s.r.Devices, d)
		if rule, ok := s.rules.Devices[d.Fingerprint]; ok && !d.Partial && d.ID != "" && d.Compatible != "" {
			s.add(Evidence{"", "PnP · PCI", rule.Name, d.Name + " · " + d.Fingerprint + " · " + rule.Reference, "Одинаковые контроллеры, подмена дескрипторов или штатная FPGA. Требуется аппаратная верификация.", "review"})
		}
		for _, old := range s.previous {
			if d.Location != "" && old.Location == d.Location && old.Fingerprint != d.Fingerprint {
				s.add(Evidence{"", "Сравнение PCI", d.Name, "В том же расположении ранее был профиль " + old.Fingerprint + " · сейчас " + d.Fingerprint, "Обновление драйвера, BIOS или замена оборудования.", "info"})
				break
			}
		}
	}
	s.dmaGroups(list)
	s.source("Устройства PCI", fmt.Sprintf("Устройств %d · неполных профилей %d", len(list), partial), len(list) > partial)
	s.extra("Все свойства PCI", fmt.Sprintf("Полностью прочитано профилей %d из %d", len(list)-partial, len(list)), len(list) > 0 && partial == 0)
	s.extra("Метаданные прошивок", fmt.Sprintf("Версию сообщили %d из %d. Содержимое FPGA не считывается.", firm, len(list)), len(list) > 0 && firm == len(list))
	s.extra("Эталонные профили", fmt.Sprintf("Подписанных правил %d", len(s.rules.Devices)), len(s.rules.Devices) > 0)
}

func headerDigest(b []byte) string { return catalog.Digest(b) }
