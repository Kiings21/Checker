package main

import (
	"fmt"
	"nova/source/internal/proof"
	"sort"
	"strings"
	"time"
)

// All exact path comparisons happen before projection. A basename match
// never creates a link. Paths are never handed to an OS opener by this code.
type witness struct {
	kind, source string
	at           time.Time
}
type localTrail struct {
	byPath  map[string][]witness
	blocked map[string]bool
	count   int
	cut     bool
}

func localKey(s string) string {
	p := lowerPath(s)
	if !drivePath(p) || p[0] < 'a' || p[0] > 'z' || len(p) > 1024 || strings.ContainsAny(p[2:], ":\r\n|*?\"<>\x00") || unsafeFormat.MatchString(p) {
		return ""
	}
	for _, v := range strings.Split(p[3:], "\\") {
		if v == "" || strings.HasSuffix(v, ".") || strings.HasSuffix(v, " ") {
			return ""
		}
	}
	return p
}
func (s *Scan) omitPartial(kind string) {
	if s.trails.blocked == nil {
		s.trails.blocked = map[string]bool{}
	}
	s.trails.blocked[kind] = true
}
func (s *Scan) retain(path, kind, source string, at time.Time) {
	if s.trails.blocked[kind] {
		return
	}
	k := localKey(path)
	if k == "" || !userArea(k) || at.IsZero() || at.After(time.Now()) || s.req.Days > 0 && time.Since(at) > time.Duration(s.req.Days)*24*time.Hour {
		return
	}
	if !strings.HasSuffix(k, ".dll") && !strings.HasSuffix(k, ".exe") && !strings.HasSuffix(k, ".asi") {
		return
	}
	t := &s.trails
	if t.byPath == nil {
		t.byPath = map[string][]witness{}
	}
	if t.count >= 12000 || len(t.byPath[k]) >= 32 {
		t.cut = true
		return
	}
	t.byPath[k] = append(t.byPath[k], witness{kind, source, at})
	t.count++
}
func only(rows []witness, kind string, from, to time.Time) (witness, bool) {
	var result witness
	for _, x := range rows {
		if x.kind != kind || x.at.Before(from) || x.at.After(to) {
			continue
		}
		if result.kind != "" {
			return witness{}, false
		}
		result = x
	}
	return result, result.kind != ""
}
func factOf(v witness, name string) observation {
	axes := map[string][2]string{"crash": {"wer", "module"}, "alert": {"defender", "alert"}, "audit": {"security", "delete"}, "bin": {"recycle", "delete"}, "live": {"memory", "module"}}
	a := axes[v.kind]
	return obs(v.source, a[0], a[1], name, v.at.UTC().Format(time.RFC3339Nano))
}

// Permit one primary specific to the game and at least one separate
// observation. Two descriptions of the same deletion never add two votes.
func evaluateLocal(e *Evidence) {
	if e.Alternative == "" || len(e.Facts) < 2 || len(e.Facts) > 3 {
		return
	}
	f := e.Facts[0]
	if f.Object == "" || !strings.EqualFold(basename(f.Object), f.Object) || f.Axis != "module" || f.Action != "observed" || len(f.Parents) != 0 {
		return
	}
	at := parseTime(f.Start)
	if at.IsZero() || at.After(time.Now()) {
		return
	}
	switch e.Rule {
	case "local-crash":
		if f.Class != "wer" {
			return
		}
	case "local-live":
		if f.Class != "memory" || len(e.Facts) != 2 {
			return
		}
	default:
		return
	}
	ids := []string{f.ID}
	alert, removal := false, false
	for _, v := range e.Facts[1:] {
		if v.Action != "observed" || len(v.Parents) != 0 || !strings.EqualFold(v.Object, f.Object) {
			return
		}
		t := parseTime(v.Start)
		if t.IsZero() || t.After(time.Now()) {
			return
		}
		switch v.Class + "/" + v.Axis {
		case "defender/alert":
			if alert || t.Sub(at).Abs() > 5*time.Minute {
				return
			}
			alert = true
		case "security/delete", "recycle/delete":
			if removal || e.Rule != "local-crash" || t.Before(at) || t.Sub(at) > 10*time.Minute {
				return
			}
			removal = true
		default:
			return
		}
		ids = append(ids, v.ID)
	}
	res := proof.Decide(e.Facts, ids)
	if !res.Review {
		return
	}
	e.Kind = "review"
	e.Critical = res.Critical
	// Removing the sole game witness always invalidates this particular rule,
	// even if the remaining observations would still form a distinct pair.
	if len(e.Facts) == 3 {
		e.Critical = []string{f.Class}
	}
	e.Fragile = len(e.Critical) > 0
}
func (s *Scan) localLinks() {
	if !s.deepGame() || s.ctx != nil && s.ctx.Err() != nil {
		return
	}
	t := &s.trails
	s.attachWindows()
	for _, v := range s.starts {
		if v.source != pcaLog && v.source != "Security 4688" {
			continue
		}
		if len(t.byPath[localKey(v.path)]) != 0 {
			s.retain(v.path, "launch", v.source, v.at)
		}
	}
	s.addAssistHistory()
	if t.cut {
		s.availability("Локальная сверка", "Превышен лимит метаданных. Неоднозначные связи не оценивались.", partial)
		return
	}
	// Avoid presenting two independent paths to the same alert as separate cases.
	handled := map[string]bool{}
	for _, e := range s.r.Evidence {
		if e.Rule == "module-alert" && len(e.Facts) == 2 {
			handled[e.Facts[1].Source] = true
		}
	}
	trusted := map[string]bool{}
	for path, hash := range s.files {
		if s.trusted(hash) {
			trusted[lowerPath(path)] = true
		}
	}
	for _, fr := range s.frames {
		for path, hash := range fr.files {
			if s.trusted(hash) {
				trusted[lowerPath(path)] = true
			}
		}
	}
	keys := make([]string, 0, len(t.byPath))
	for k := range t.byPath {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	total := 0
	for _, k := range keys {
		if s.ctx != nil && s.ctx.Err() != nil {
			return
		}
		var rows []witness
		for _, row := range t.byPath[k] {
			if !t.blocked[row.kind] {
				rows = append(rows, row)
			}
		}
		name := basename(k)
		if trusted[k] {
			continue
		}
		if strings.HasSuffix(k, ".exe") {
			if !s.regHandled[k] {
				s.launchResidue(k, rows)
			}
			continue
		}
		if total >= 128 {
			s.availability("Локальная сверка", "Показаны первые 128 цепочек.", partial)
			return
		}

		if crash, ok := only(rows, "crash", time.Time{}, time.Now()); ok {
			at := crash.at
			facts := []observation{factOf(crash, name)}
			src := []string{crash.source}
			tag := ""
			if d, ok := only(rows, "alert", at.Add(-5*time.Minute), at.Add(5*time.Minute)); ok && !handled[d.source] {
				facts = append(facts, factOf(d, name))
				src = append(src, d.source)
				handled[d.source] = true
			}
			var removing []witness
			for _, x := range rows {
				if (x.kind == "bin" || x.kind == "audit") && !x.at.Before(at) && x.at.Sub(at) <= 10*time.Minute {
					removing = append(removing, x)
				}
			}
			_, sysmon := only(rows, "sysmon", at, at.Add(10*time.Minute))
			if len(removing) == 1 && !sysmon {
				x := removing[0]
				facts = append(facts, factOf(x, name))
				src = append(src, x.source)
				tag = "cleanup"
			}
			if len(facts) > 1 {
				title := "Модуль из отчёта о сбое и обнаружение Defender"
				if tag != "" {
					title = "После сбоя игры удалён файл по пути модуля"
				}
				s.add(Evidence{Rule: "local-crash", Facts: facts, Time: stamp(at), Source: strings.Join(src, " + "), Title: title, Tag: tag, Fact: name + " · совпали полные локальные пути. Содержимое файла на момент сбоя неизвестно.", Alternative: "Проверьте обновления клиента, карантин и штатные временные библиотеки. Модуль мог быть заменён, причина сбоя не установлена."})
				total++
			}
		}
		// Require two complete snapshots from exactly one process lifetime.
		if !s.req.Memory {
			continue
		}
		var sample witness
		var digest string
		matches := 0
		for id, frame := range s.frames {
			h, exists := frame.files[k]
			if !exists {
				continue
			}
			matches++
			if validHash(h) && !s.trusted(h) && !s.incompleteFrame[id] && s.stable[id+"|"+fileKey(k, h)] {
				sample = witness{"live", "Повторные снимки игрового процесса", parseTime(frame.at)}
				digest = h
			}
		}
		if matches != 1 || digest == "" || sample.at.IsZero() {
			continue
		}
		d, ok := only(rows, "alert", sample.at.Add(-5*time.Minute), sample.at.Add(5*time.Minute))
		if !ok || handled[d.source] {
			continue
		}
		handled[d.source] = true
		s.add(Evidence{Rule: "local-live", Facts: []observation{factOf(sample, name), factOf(d, name)}, Time: stamp(sample.at), Source: sample.source + " + " + d.source, Title: "Игровой модуль в двух снимках и обнаружение Defender", Fact: name + " · путь совпал · SHA-256 файла на диске " + digest, Alternative: "Проверьте разрешённые модификации, ошибку антивируса и замену файла. Хеш относится к диску, факт применения функции не установлен."})
		total++
	}
	if t.count == 0 {
		s.availability("Локальная сверка", "Нет подходящих первичных записей для сравнения путей.", notApplicable)
		return
	}
	if len(t.blocked) > 0 {
		s.availability("Локальная сверка", fmt.Sprintf("Связей без Sysmon %d. Неполные выборки исключены из сопоставления.", total), partial)
		return
	}
	s.counted("Локальная сверка", fmt.Sprintf("Связей без Sysmon %d. Сопоставлены только доступные записи. Совпадение пути не подтверждает неизменность файла.", total), total, true)
}
