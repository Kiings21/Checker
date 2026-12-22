package main

import (
	"fmt"
	"nova/source/internal/proof"
	"strings"
	"time"
)

type observation = proof.Fact

var obs = proof.Observation

// Typed joins are created where the unredacted input is still available.
// The policy never parses display text or inherits the collector's verdict.
func evaluate(e *Evidence, cancel bool) {
	e.Kind = "info"
	e.Critical = nil
	e.Fragile = false
	if strings.HasPrefix(e.Rule, "local-") {
		if !cancel {
			evaluateLocal(e)
		}
		return
	}
	var required []string
	switch e.Rule {
	case "thread-registry-removal":
		if !removalProof(e) {
			return
		}
		required = []string{"evtx/thread", e.Facts[1].Class + "/" + e.Facts[1].Axis, e.Facts[2].Class + "/delete"}
	case "catalog-frame":
		if !validFrameProof(e.Facts) {
			return
		}
		required = []string{"memory/module", "fs_content/hash", "fs_content/game"}
	case "module-alert":
		required = []string{"evtx/load", "defender/alert"}
	case "contact-removed":
		required = []string{"evtx/thread", "ntfs/delete"}
	case "contact-registry":
		required = []string{"evtx/thread", "registry/activity"}
	case "contact-pca":
		required = []string{"evtx/thread", "registry/presence"}
	case "contact-memory":
		required = []string{"evtx/thread", "memory/private-image"}
	case "archive-thread":
		required = []string{"archive/content", "evtx/thread"}
	case "archive-module":
		required = []string{"archive/content", "memory/module"}
	case "pci-install":
		required = []string{"hardware/configuration", "execution_cache/activity", "setup/setup"}
	case "crash-delete":
		required = []string{"wer/module", "evtx/delete"}
	default:
		return
	}
	if cancel || e.Alternative == "" || len(e.Facts) != len(required) {
		return
	}
	ids := []string{}
	for i, f := range e.Facts {
		if f.Class+"/"+f.Axis != required[i] || f.Object == "" || f.Action != "observed" {
			return
		}
		ids = append(ids, f.ID)
	}
	switch e.Rule {
	case "module-alert", "crash-delete":
		a, b := e.Facts[0], e.Facts[1]
		if !strings.EqualFold(a.Object, b.Object) {
			return
		}
		if e.Rule == "module-alert" && (!near(a.Start, b.Start, 5*time.Minute) || e.Run <= 0) {
			return
		}
		if e.Rule == "crash-delete" && (!near(a.Start, b.Start, 10*time.Minute) || parseTime(b.Start).Before(parseTime(a.Start))) {
			return
		}
	case "pci-install":
		if !near(e.Facts[1].Start, e.Facts[2].Start, 10*time.Minute) {
			return
		}
	case "contact-removed", "contact-registry", "contact-pca", "contact-memory", "archive-thread":
		if e.Run <= 0 {
			return
		}
	}
	r := proof.Decide(e.Facts, ids)
	if !r.Review {
		return
	}
	e.Kind = "review"
	e.Critical = r.Critical
	// All required axes must survive an ablation, even for a three-way join.
	for _, f := range e.Facts {
		missing := true
		for _, c := range e.Critical {
			if c == f.Class {
				missing = false
			}
		}
		if missing {
			e.Critical = append(e.Critical, f.Class)
		}
	}
	e.Fragile = len(e.Critical) > 0
}
func (s *Scan) finalizeSentinel(cancel bool) {
	r := &s.r
	r.Engine = proof.Version
	if r.Mode == "game" && !s.req.Memory {
		s.availability("Охват сеанса", "Выбрана история без чтения памяти. Текущее состояние модулей не проверялось.", partial)
	}
	r.Results = nil
	if r.Mode == "game" && (r.Publisher == "" || len(s.rules.Files) == 0 || len(s.rules.Games) == 0) {
		s.availability("Эталоны игры и модулей", "Нет полного подписанного каталога. Доступны поведенческие проверки.", unavailable)
	}
	for i := range r.Evidence {
		e := &r.Evidence[i]
		if e.basis == signedLoad {
			e.Rule = "catalog"
			e.Title = "Совпадение по каталогу · " + e.Title
			e.Fact += " · Нужна независимая проверка загрузки."
		}
		if e.Rule == "" {
			e.Rule = "context"
		}
		for j := range e.Facts {
			f := &e.Facts[j]
			f.Acquired = e.ObservedAt
			if f.Acquired == "" {
				f.Acquired = now()
			}
			f.Parser = proof.Version
			f.Trust = "local-os"
			f.Precision = "source"
			if f.Start == "" {
				f.Precision = "unknown"
			}
		}
		evaluate(e, cancel)
	}

	r.hideIdentifiers()
	r.recount()
	r.finish(cancel)
	for i := range r.Devices {
		r.Devices[i].Fingerprint = ""
	}

}
func (r *Report) recount() {
	r.Results = nil
	for _, g := range r.Runs {
		if g.Record <= 0 {
			continue
		}
		v := RunResult{Record: g.Record, Game: g.Game, Start: g.Start, Loads: g.Loads, Selected: r.Session != nil && g.GUID != "" && g.GUID == r.Session.GUID}
		for _, e := range r.Evidence {
			if e.Run == g.Record {
				if e.Kind == "review" {
					v.Review++
				} else {
					v.Info++
				}
			}
		}
		r.Results = append(r.Results, v)
	}
}
func sysFact(v Event, axis, object string) observation {
	f := obs(sysref(v), "evtx", axis, basename(object), v.When)
	if axis == "load" && v.ID == 7 && object == v.Module && validHash(v.Hash) {
		f.SHA256 = v.Hash
	}
	return f
}

func (s *Scan) correlateCrash(game string, when time.Time, modules []string) {
	if !gameImage(game) || when.IsZero() || when.After(time.Now()) {
		return
	}
	index := map[string]Event{}
	dup := map[string]bool{}
	for _, d := range s.targetEvents {
		if (d.ID != 23 && d.ID != 26) || !validHash(d.Hash) || s.trusted(d.Hash) || d.Record <= 0 {
			continue
		}
		t := parseTime(d.When)
		if t.Before(when) || t.After(time.Now()) || t.Sub(when) > 10*time.Minute {
			continue
		}
		k := lowerPath(d.File)
		dup[k] = index[k].ID != 0
		index[k] = d
	}
	for _, p := range modules {
		s.retain(p, "crash", "WER · "+basename(game), when)
		k := lowerPath(p)
		d, ok := index[k]
		if !ok || dup[k] || !userArea(p) {
			continue
		}
		s.retain(p, "sysmon", sysref(d), parseTime(d.When))
		s.add(Evidence{Rule: "crash-delete", Facts: []observation{obs("Report.wer", "wer", "module", basename(p), stamp(when)), sysFact(d, "delete", d.File)}, Time: d.When, Source: "WER + " + sysref(d), Tag: "cleanup", Title: "После сбоя игры удалён файл по пути модуля", Fact: fmt.Sprintf("%s · %s · сбой %s · удаление, SHA-256 %s", basename(game), basename(p), stamp(when), d.Hash), Alternative: "Путь мог быть переиспользован. Возможны очистка временного модуля или карантин. WER не подтверждает хеш или причину сбоя."})
	}
}
func parseCrash(data []byte) (string, time.Time, []string) {
	if len(data) > 512<<10 {
		return "", time.Time{}, nil
	}
	text := string(data)
	if strings.HasPrefix(text, "\xff\xfe") {
		if len(data)%2 != 0 {
			return "", time.Time{}, nil
		}
		text = wideText(data[2:])
	}
	var game string
	var at time.Time
	var modules []string
	for _, line := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || len(v) > 1024 {
			continue
		}
		switch {
		case k == "AppPath":
			if game != "" || !gameImage(v) {
				return "", time.Time{}, nil
			}
			game = v
		case k == "EventTime":
			var n uint64
			if _, err := fmt.Sscanf(v, "%d", &n); err != nil || fmt.Sprint(n) != v || !at.IsZero() {
				return "", time.Time{}, nil
			}
			var b [8]byte
			le.PutUint64(b[:], n)
			at = fileTime(b[:])
		case strings.HasPrefix(k, "LoadedModule[") && strings.HasSuffix(k, "]") && drivePath(v) && strings.HasSuffix(lowerPath(v), ".dll") && len(modules) < 1024:
			modules = append(modules, v)
		}
	}
	return game, at, modules
}

// One handle pair is one observation. The audit rows are not independent.
// Reject reuse or ambiguous joins in the selected sample. Never infer intent.
func (s *Scan) auditDeletes(rows []Event) {
	type key struct{ session, pid, handle, image string }
	type pair struct {
		access, deleted Event
		ambiguous       bool
	}
	index := map[key]pair{}
	for _, v := range rows {
		if v.Record <= 0 || v.Image == "" || v.Channel == "" || v.Access == "" || v.PID == "" || v.Access == "0x0" || v.PID == "0x0" {
			continue
		}
		k := key{v.Channel, v.PID, v.Access, lowerPath(v.Image)}
		p := index[k]
		switch v.ID {
		case 4663:
			p.ambiguous = p.ambiguous || p.access.ID != 0
			p.access = v
		case 4660:
			p.ambiguous = p.ambiguous || p.deleted.ID != 0
			p.deleted = v
		default:
			continue
		}
		index[k] = p
	}
	loads := map[string]Event{}
	dup := map[string]bool{}
	life := lifetimes(s.targetEvents)
	for _, v := range s.targetEvents {
		if v.ID != 7 || !life[v.Guid].contains(v) || !validHash(v.Hash) || !userArea(v.Module) || s.trusted(v.Hash) {
			continue
		}
		k := lowerPath(v.Module)
		dup[k] = loads[k].ID != 0
		loads[k] = v
	}
	for _, p := range index {
		a, d := p.access, p.deleted
		k := lowerPath(a.File)
		v, ok := loads[k]
		if !p.ambiguous && a.Record > 0 && a.Record < d.Record && near(a.When, d.When, 2*time.Second) && !parseTime(a.When).After(parseTime(d.When)) && !parseTime(d.When).After(time.Now()) {
			s.retain(a.File, "audit", fmt.Sprintf("Security 4663 №%d + 4660 №%d", a.Record, d.Record), parseTime(d.When))
		} else {
			continue
		}
		if !ok || dup[k] || !near(a.When, v.When, 10*time.Minute) || parseTime(a.When).Before(parseTime(v.When)) {
			continue
		}
		src := fmt.Sprintf("Security 4663 №%d + 4660 №%d", a.Record, d.Record)
		actor := basename(d.Image)
		s.r.Chain = append(s.r.Chain, record{d.When, basename(a.File), "Вероятное удаление по пути модуля", src, "", actor, life[v.Guid].start.Record})
		s.add(Evidence{Run: life[v.Guid].start.Record, Source: src + " + " + sysref(v), Tag: "cleanup", Kind: "info", Time: d.When, Title: "Удаление по пути загруженного модуля", Fact: basename(a.File) + " · предполагаемый инициатор " + actor, Alternative: "Возможны повторное использование хендла, смена файла, штатное обновление или карантин. Оба события аудита считаются одним наблюдением."})
	}
}

func (s *Scan) collect(name string, fn func()) (complete bool) {
	if s.ctx != nil && s.ctx.Err() != nil {
		return false
	}
	defer func() {
		if recover() != nil {
			s.source(name, "Сбой обработки источника. Сведения неполны.", false)
			s.r.Limited = true
		}
	}()
	fn()
	return true
}

// Boundary of last resort. A failed finalization cannot leave a green
// status, partial attribution or unredacted fields on the transport.
func (s *Scan) safeFinish(cancel bool) {
	defer func() {
		if recover() != nil {
			s.r = Report{Mode: s.req.Mode, Start: s.r.Start, ID: s.r.ID, Engine: proof.Version, Limited: true, Sources: []Source{{Name: "Формирование отчёта", Detail: "Внутренняя ошибка. Непроверенные данные исключены."}}}
			s.r.finish(true)
		}
	}()
	s.finalizeSentinel(cancel)
}
