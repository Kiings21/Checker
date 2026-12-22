package main

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Counts are metadata only. An absent key in Counts means unavailable, never zero.
type RegistryFrame struct {
	At     string
	Counts map[string]int
}
type RegistryAudit struct {
	Changes               []regDiff `json:",omitempty"`
	Previous              *RegistryFrame
	Start                 RegistryFrame
	End                   *RegistryFrame
	LogRead, LogPartial   bool
	Deletions             map[string]int
	Drops, Bursts, Linked int
}
type regRemoval struct {
	When, Store, Action, Guid, Image string
	Record                           int64
	Root, OwnPCA, OwnEntry           bool
}
type registryLog struct {
	Events        []regRemoval
	Cut           bool
	Read, Skipped int
}

func (s *Scan) deepGame() bool { return s.req.Deep && s.req.Mode == "game" }

func priorCounts(reports []Report, start time.Time, days int) *RegistryFrame {
	for _, r := range reports {
		if r.Mode != "game" || r.Cancelled || r.Registry == nil || r.Registry.End == nil {
			continue
		}
		f := r.Registry.End
		t := parseTime(f.At)
		if len(f.Counts) > 0 && !t.IsZero() && !t.After(start) && start.Sub(t) <= time.Duration(days)*24*time.Hour {
			return f
		}
	}
	return nil
}
func (s *Scan) beginRegistry(f RegistryFrame) {
	if !s.deepGame() {
		return
	}
	s.r.Registry = &RegistryAudit{Previous: s.priorRegistry, Start: f, Deletions: map[string]int{}}
	if s.priorRegistry != nil {
		s.compareRegistry(*s.priorRegistry, f, "С прошлого отчёта")
	}
}
func (s *Scan) endRegistry(f RegistryFrame) {
	a := s.r.Registry
	if a == nil || !s.deepGame() {
		return
	}
	a.End = &f
	n := s.compareRegistry(a.Start, f, "Во время проверки")
	var missing []string
	for _, k := range []string{"UserAssist", "MUICache", "PCA"} {
		_, aok := a.Start.Counts[k]
		_, bok := f.Counts[k]
		if !aok || !bok {
			missing = append(missing, k)
		}
	}
	detail := fmt.Sprintf("Сопоставлено %d из 3 хранилищ.", n)
	if len(missing) > 0 {
		detail += " Нет двух снимков для " + strings.Join(missing, ", ") + "."
	}
	s.counted("Реестр · снимки", detail, n, n == 3)
}
func (s *Scan) compareRegistry(before, after RegistryFrame, period string) int {
	start, end := parseTime(before.At), parseTime(after.At)
	if start.IsZero() || end.IsZero() || end.Before(start) {
		return 0
	}
	var drops []string
	n := 0
	for _, store := range []string{"UserAssist", "MUICache", "PCA"} {
		a, ok := before.Counts[store]
		b, found := after.Counts[store]
		if !ok || !found || a < 0 || b < 0 {
			continue
		}
		n++
		if a >= 10 && b <= a/4 {
			drops = append(drops, fmt.Sprintf("%s %d → %d", store, a, b))
		}
	}
	if len(drops) > 0 {
		if s.r.Mode == "game" {
			s.r.Limited = true
		}
		s.r.Registry.Drops += len(drops)
		s.add(Evidence{Time: after.At, Tag: "cleanup", Source: "Реестр · сравнение снимков", Title: "Заметное сокращение истории", Fact: period + " · " + strings.Join(drops, ", ") + " · начало интервала " + before.At, Alternative: "Это изменение числа значений. Сброс профиля, обновление и штатная очистка также сокращают историю. Момент и причина удаления неизвестны.", Kind: "info"})
	}
	return n
}

func (s *Scan) acceptRegEvents(log registryLog) {
	a := s.r.Registry
	if !s.deepGame() || a == nil {
		return
	}
	seen := map[int64]bool{}
	now := time.Now()
	for _, v := range log.Events {
		switch v.Store {
		case "UserAssist", "MUICache", "PCA", "BAM", "DAM":
		default:
			log.Skipped++
			continue
		}
		at := parseTime(v.When)
		if v.Record <= 0 || seen[v.Record] || at.IsZero() || at.After(now) || now.Sub(at) > time.Duration(s.req.Days)*24*time.Hour ||
			(v.Action != "DeleteKey" && v.Action != "DeleteValue") || v.Root && v.Action != "DeleteKey" || v.OwnPCA && (v.Store != "PCA" || v.Action != "DeleteValue") {
			log.Skipped++
			continue
		}
		if v.OwnEntry && (v.Action != "DeleteValue" || v.Store != "MUICache" && v.Store != "UserAssist") {
			log.Skipped++
			continue
		}
		seen[v.Record] = true
		a.Deletions[v.Store]++
		s.regEvents = append(s.regEvents, v)
	}
	a.LogRead = true
	a.LogPartial = log.Cut || log.Skipped > 0
	s.r.Stats.Events += int64(len(s.regEvents))
	s.counted("Удаления в реестре · Sysmon 12", fmt.Sprintf("Прочитано %d · удалений в выбранных ветвях %d · пропусков %d. Лимит 6 000. Отсутствие записей не исключает очистку.", log.Read, len(s.regEvents), log.Skipped), log.Read, !a.LogPartial)
}

type gameContact struct{ Start, Action, Game Event }

func actorKey(id, image string) string { return strings.ToLower(id) + "|" + lowerPath(image) }

// The caller already validated user, process creation, session lifetime,
// target path, Event ID, source path and historical SHA-256.
func (s *Scan) reviewContacts(contacts []gameContact) {
	actors := map[string][]gameContact{}
	threads := map[string][]gameContact{}
	pairs := map[[2]string]bool{}
	for _, c := range contacts {
		key := actorKey(c.Action.Guid, c.Action.Image)
		actors[key] = append(actors[key], c)
		pair := [2]string{c.Start.Guid, c.Game.Guid}
		if c.Action.ID == 8 && !systemPath(c.Start.Image) && !pairs[pair] {
			pairs[pair] = true
			threads[c.Start.Hash] = append(threads[c.Start.Hash], c)
		}
	}
	for _, rows := range actors {
		sort.Slice(rows, func(i, j int) bool { return rows[i].Action.Record < rows[j].Action.Record })
	}
	s.reviewBursts(actors)
	keys := make([]string, 0, len(threads))
	for h := range threads {
		keys = append(keys, h)
	}
	sort.Strings(keys)
	for _, h := range keys {
		list := threads[h]
		sort.Slice(list, func(i, j int) bool { return list[i].Action.Record < list[j].Action.Record })
		// Require two distinct source launches and game launches, not repeated calls
		// from a single overlay or different labels for the same running process.
		for i, b := range list {
			if s.ctx.Err() != nil {
				return
			}
			found := false
			for _, a := range list[:i] {
				if strings.EqualFold(a.Start.Guid, b.Start.Guid) || strings.EqualFold(a.Game.Guid, b.Game.Guid) || strings.EqualFold(basename(a.Start.Image), basename(b.Start.Image)) || a.Action.Record >= b.Game.Record || !parseTime(b.Game.When).After(parseTime(a.Action.When)) {
					continue
				}
				c := s.dossier(b.Start.Image, h)
				c.review = true
				fact := basename(a.Start.Image) + " → " + basename(b.Start.Image) + " · SHA-256 " + h
				s.add(Evidence{Time: b.Action.When, Source: sysref(a.Action) + " + " + sysref(b.Action), Title: "Одна программа под разными именами создавала потоки в игре", Fact: fact, Alternative: "В двух разных запусках игры совпал хеш процесса-источника. Проверьте оверлеи, средства записи и защиты. Назначение потока неизвестно.", Kind: "review"})
				c.note(b.Action.When, "Связь сеансов", "Одинаковый SHA-256 при разных именах · "+basename(a.Start.Image)+" → "+basename(b.Start.Image), b.Start.Image)
				found = true
				break
			}
			if found {
				break
			}
		}
	}
}

// Keep the strongest two-minute burst for each actor. Count separate
// families, not different paths within UserAssist or different BAM aliases.
func (s *Scan) reviewBursts(actors map[string][]gameContact) {
	a := s.r.Registry
	if a == nil || !s.deepGame() {
		return
	}
	byActor := map[string][]regRemoval{}
	for _, v := range s.regEvents {
		if v.Guid == "" || v.Image == "" || v.Guid == "{00000000-0000-0000-0000-000000000000}" || v.Guid == "-" {
			continue
		}
		key := actorKey(v.Guid, v.Image)
		byActor[key] = append(byActor[key], v)
	}
	keys := make([]string, 0, len(byActor))
	for k := range byActor {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if s.ctx.Err() != nil {
			return
		}
		rows := byActor[key]
		sort.Slice(rows, func(i, j int) bool { return rows[i].Record < rows[j].Record })
		contacts := actors[key]
		// A single, precisely attributed deletion is useful even without a burst.
		for _, v := range rows {
			if !v.OwnPCA {
				continue
			}
			contact, ok := precedingContact(contacts, v, v)
			if !ok {
				continue
			}
			a.Linked++
			src := sysref(contact.Action) + fmt.Sprintf(" + Sysmon 12 · №%d", v.Record)
			c := s.dossier(contact.Start.Image, contact.Start.Hash)
			c.review = true
			c.note(v.When, src, "Удалена собственная запись совместимости PCA", v.Image)
			s.add(Evidence{Time: v.When, Tag: "cleanup", Source: src, Title: "Процесс удалил свою запись PCA после обращения к игре", Fact: basename(v.Image) + " · " + basename(contact.Game.Image) + " · SHA-256 " + contact.Start.Hash, Alternative: "Совпали процесс и путь в реестре. Установщики и обновления могут менять записи совместимости. Требуется ручная проверка.", Kind: "review"})
			break
		}
		counts, roots := map[string]int{}, map[string]int{}
		left, best, linked := 0, 0, false
		var evidence Evidence
		var link gameContact
		for i, last := range rows {
			t := parseTime(last.When)
			if i > 0 && t.Before(parseTime(rows[i-1].When)) {
				left = i
				clear(counts)
				clear(roots)
			}
			counts[last.Store]++
			if last.Root {
				roots[last.Store]++
			}
			for left < i && t.Sub(parseTime(rows[left].When)) > 2*time.Minute {
				old := rows[left]
				left++
				counts[old.Store]--
				if counts[old.Store] == 0 {
					delete(counts, old.Store)
				}
				if old.Root {
					roots[old.Store]--
					if roots[old.Store] == 0 {
						delete(roots, old.Store)
					}
				}
			}
			n := i - left + 1
			if len(counts) < 2 || n < 6 && len(roots) < 2 {
				continue
			}
			first := rows[left]
			contact, match := precedingContact(contacts, first, last)
			if linked && !match || linked == match && n <= best {
				continue
			}
			linked, best, link = match, n, contact
			var stores []string
			for k := range counts {
				stores = append(stores, k)
			}
			sort.Strings(stores)
			title, kind := "Серия удалений в нескольких разделах реестра", "info"
			ref := fmt.Sprintf("Sysmon 12 · №%d–%d", first.Record, last.Record)
			fact := fmt.Sprintf("%s · %s · операций %d", basename(first.Image), strings.Join(stores, ", "), n)
			if match {
				title, kind = "Процесс обращался к игре и удалял записи реестра", "review"
				ref = sysref(contact.Action) + " + " + ref
				fact += " · " + basename(contact.Game.Image) + " · SHA-256 " + contact.Start.Hash
			}
			evidence = Evidence{Time: last.When, Source: ref, Title: title, Fact: fact, Alternative: "Сопоставлены события одного процесса. Причиной может быть обслуживание системы или обновление. Удаление записей не устанавливает использование чита.", Kind: kind}
		}
		if best == 0 {
			continue
		}
		a.Bursts++
		if linked {
			a.Linked++
			c := s.dossier(link.Start.Image, link.Start.Hash)
			c.review = true
			c.note(evidence.Time, evidence.Source, "Серия удалений в реестре после обращения к игре", link.Start.Image)
		}
		evidence.Tag = "cleanup"
		s.add(evidence)
	}
}

// Look back only in the same process, with both time and record ordering.
// The latest previous contact must predate the deletion in both clocks.
func precedingContact(contacts []gameContact, first, last regRemoval) (gameContact, bool) {
	i := sort.Search(len(contacts), func(i int) bool { return contacts[i].Action.Record >= first.Record })
	if i == 0 {
		return gameContact{}, false
	}
	c := contacts[i-1]
	at := parseTime(c.Action.When)
	return c, !at.IsZero() && !at.After(parseTime(first.When)) && parseTime(last.When).Sub(at) <= 30*time.Minute
}
