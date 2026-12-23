package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"nova/source/internal/catalog"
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
	Drives, Memory                    bool
	Analyze, Archives, Journal        bool
	Baseline                          string
	Inputs                            []Selected
	Mode                              string
	Consent, Save, Watch, MailConsent bool
	Email                             string
	Days                              int
	Cross, BrowserHistory             bool
	After, Deep                       bool
	FirmwareHash                      string
}
type Evidence struct {
	History                                      []primaryEvent `json:",omitempty"`
	Rule                                         string
	ObservedAt                                   string
	TimeInferred                                 bool
	Facts                                        []observation
	Critical                                     []string
	Fragile                                      bool
	basis                                        basis
	Run                                          int64 `json:",omitempty"`
	Time, Source, Title, Fact, Alternative, Kind string
	Tag                                          string `json:",omitempty"`
}
type Source struct {
	State        string `json:",omitempty"`
	Name, Detail string
	OK, Optional bool
}
type Device struct {
	Group                                                                                 string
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
	Schema       int `json:"schema_version,omitempty"`
	Engine       string
	Chain        []record
	Outcome      string
	Constraints  []constraint   `json:",omitempty"`
	GhostPCI     map[string]int `json:",omitempty"`
	Limited      bool
	Summary      []string
	GameState    string         `json:",omitempty"`
	Coverage     *Coverage      `json:",omitempty"`
	Volumes      []VolumeStats  `json:",omitempty"`
	Registry     *RegistryAudit `json:",omitempty"`
	Cases        []Case
	Runs         []GameRun
	Results      []RunResult `json:",omitempty"`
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
	assist      []launchRecord
	regHandled  map[string]bool
	regTraceCut bool
	regContacts []gameContact
	beforeIndex regIndex
	lost        map[string][]regDiff
	trails      localTrail
	windows     []gameWindow

	incompleteFrame      map[string]bool
	driverLog            *Trace
	stable               map[string]bool
	moduleLimit          bool
	priorUSN, currentUSN *journalMark
	missing              map[string]bool
	cycles               []lifecycle
	regEvents            []regRemoval
	priorRegistry        *RegistryFrame
	previousBoard        string
	cases                map[string]*Case
	frames               map[string]moduleFrame
	meta                 map[string]os.FileInfo
	codes                map[string]string
	moduleIndex          map[string]int
	old                  []Report
	private              map[string][]time.Time
	targetEvents         []Event
	starts               []launchRecord
	downloads            map[string]download
	keywordKeys          []string
	livePID              string
	liveStart            time.Time
	liveName             string
	activeSources        map[string]bool
	archiveItems         []archiveItem
	vanished             []vanishedModule
	ctx                  context.Context
	req                  Request
	r                    Report
	rules                catalog.Rules
	notify               func(string, int)
	seen                 map[string]bool
	previous             []Device
	files                map[string]string
	checked              int
	moduleReads          int
	moduleBytes          int64
	bytes                int64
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

	if e.Rule != "" {
		evaluate(&e, false)
	}
	if e.Tag == "" && s.req.Mode == "dma" {
		e.Tag = "hw"
	}
	if e.Alternative == "" {
		e.Alternative = "Возможны обслуживание системы или обновление программ."
	}
	e.ObservedAt = now()
	if e.Time == "" {
		e.TimeInferred = true
		e.Time = e.ObservedAt
	}
	if s.seen == nil {
		s.seen = map[string]bool{}
	}
	key := fmt.Sprint(e.Run, "|", e.basis, "|") + e.Kind + "|" + e.Source + "|" + e.Title + "|" + e.Fact
	for _, p := range e.History {
		key += "|" + p.Key + "/" + p.Record
	}
	if s.seen[key] {
		return
	}
	s.seen[key] = true
	if len(s.r.Evidence) >= 500 {
		if rank := e.queueRank(); rank > 0 {
			replace := -1
			for i, existing := range s.r.Evidence {
				if existing.queueRank() < rank {
					replace = i
					rank = existing.queueRank()
					if rank == 0 {
						break
					}
				}
			}
			if replace >= 0 {
				s.r.Evidence[replace] = e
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
	if r.Schema == 0 {
		r.Schema = 2
	}
	r.Cancelled = cancel
	r.End = now()
	r.Build = build
	defer r.summarize()
	if len(r.Sources) > 0 && (r.Mode == "game" || r.Mode == "dma") {
		r.tally()
	}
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
	if r.Coverage != nil && (r.Coverage.Partial+r.Coverage.Unavailable > 0) {
		r.Limited = true
	}
	if r.Complete && !r.Limited {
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
	s.matchRun(hash, src, at, stage, detail, inGame, 0)
}
func (s *Scan) matchRun(hash, src, at, stage, detail string, inGame bool, run int64) {
	if item, ok := s.rules.Tools[hash]; ok && !s.trusted(hash) {
		s.add(Evidence{Run: run, Time: at, Source: src, Title: stage + " · " + item.Name, Fact: detail + " · " + hash + " · " + item.Reference, Alternative: "Проверьте назначение инструмента. Совпадение не доказывает участие в игре.", Kind: "review"})
	}
	rule, ok := s.rules.Files[hash]
	if !ok {
		return
	}
	proof := single
	k := "review"
	if inGame && s.r.Publisher != "" {
		k = "confirmed"
		proof = signedLoad
	}
	s.add(Evidence{Run: run, basis: proof, Time: at, Source: src, Title: stage + " · " + rule.Name, Fact: detail + " · SHA-256 " + hash + " · " + rule.Reference, Alternative: "Проверьте происхождение сигнатуры, сеанс, подлинность журнала и назначение файла. Загрузка модуля не доказывает применение функции.", Kind: k})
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
		// Re-read matching signed images for the next game snapshot.
		// A cached digest cannot establish a second observation of on-disk bytes.
		hash := s.files[path]
		_, bad := s.rules.Files[hash]
		_, game := s.rules.Games[hash]
		if origin != "Путь модуля игры" || !validHash(s.r.Publisher) || (!game && !bad) {
			return hash, true
		}
	}
	// Reserve a separate allowance for a game launched after the disk checks.
	reads, used := &s.checked, &s.bytes
	if origin == "Путь модуля игры" {
		reads, used = &s.moduleReads, &s.moduleBytes
	}
	if e != nil || !info.Mode().IsRegular() || info.Size() > 512<<20 || *used+info.Size() > 4<<30 || *reads >= 5000 {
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
	codeDigest := codeHash(f, total)
	current, err := os.Lstat(path)
	if err != nil || !os.SameFile(i, current) || current.Size() != total || !current.ModTime().Equal(i.ModTime()) {
		return "", false
	}
	s.files[path] = sum
	s.meta[path] = i
	s.codes[path] = codeDigest
	if code := s.codes[path]; code != "" {
		if s.req.Deep && origin != "Путь модуля игры" {
			s.nameSignal(path, "", sum, "", origin)
		}
		s.r.Stats.Executables++
		if rule, ok := s.rules.Code[code]; ok && !s.trusted(sum) {
			s.add(Evidence{Time: "", Source: origin, Title: "Совпали исполняемые секции · " + rule.Name, Fact: filepath.Base(path) + " · код " + code + " · файл " + sum + " · " + rule.Reference, Alternative: "Совместное использование библиотеки или одинаковые сборки. Запуск не доказан.", Kind: "review"})
		}
	}
	s.r.Stats.Files++
	s.r.Stats.Bytes += total
	(*reads)++
	*used += total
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
		if d.ID == "" || d.Compatible == "" {
			d.Partial = true
		}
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
			s.add(Evidence{Time: "", Source: "PnP · PCI", Title: rule.Name, Fact: d.Name + " · " + d.Fingerprint + " · " + rule.Reference, Alternative: "Одинаковые контроллеры, подмена дескрипторов или штатная FPGA. Требуется аппаратная верификация.", Kind: "review"})
		}
		for _, old := range s.previous {
			if !d.Partial && !old.Partial && d.Location != "" && old.Location == d.Location && old.Fingerprint != d.Fingerprint {
				s.add(Evidence{Time: "", Source: "Сравнение PCI", Title: d.Name, Fact: "В том же расположении ранее был профиль " + old.Fingerprint + " · сейчас " + d.Fingerprint, Alternative: "Обновление драйвера, BIOS или замена оборудования.", Kind: "info"})
				break
			}
		}
	}
	s.dmaGroups(list)
	s.source("Устройства PCI", fmt.Sprintf("Устройств %d · неполных профилей %d", len(list), partial), len(list) > partial)
	s.extra("Все свойства PCI", fmt.Sprintf("Полностью прочитано профилей %d из %d", len(list)-partial, len(list)), len(list) > 0 && partial == 0)
	s.availability("Метаданные прошивок", fmt.Sprintf("Версию сообщили %d из %d. Содержимое FPGA не считывается.", firm, len(list)), map[bool]string{true: checked, false: notApplicable}[firm > 0])
	s.dependent("Эталонные профили", fmt.Sprintf("Подписанных правил %d", len(s.rules.Devices)), len(s.rules.Devices) > 0)
}

func headerDigest(b []byte) string { return catalog.Digest(b) }
