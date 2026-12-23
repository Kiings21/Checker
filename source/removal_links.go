package main

import (
	"strings"
	"time"
)

// A recorded deletion can refer to a copy. Do not claim a rename without USN.
// Require a second user process, same folder, an independent registry timestamp
// for the original path and an actual missing-file result (not access denied).
func (s *Scan) registryRemoval(contacts []gameContact, events []Event, reported map[string]bool) {
	if !s.deepGame() || len(s.missing) == 0 || len(contacts) == 0 {
		return
	}
	starts := map[string]Event{}
	deletions := map[string]Event{}
	duplicate := map[string]bool{}
	for _, v := range events {
		if !knownActor(v.Guid) || v.Record <= 0 || v.OtherUser {
			continue
		}
		if v.ID == 1 {
			starts[v.Guid] = v
			continue
		}
		if (v.ID != 23 && v.ID != 26) || !validHash(v.Hash) || !userArea(v.File) {
			continue
		}
		if _, ok := deletions[v.Hash]; ok {
			duplicate[v.Hash] = true
		}
		deletions[v.Hash] = v
	}
	launches := map[string][]launchRecord{}
	for _, l := range s.starts {
		if (l.source == "BAM" || l.source == "DAM" || l.source == "UserAssist") && !l.at.IsZero() && s.missing[lowerPath(l.path)] {
			launches[lowerPath(l.path)] = append(launches[lowerPath(l.path)], l)
		}
	}
	folder := func(p string) string { p = lowerPath(p); return p[:strings.LastIndexByte(p, '\\')+1] }
	for _, c := range contacts {
		if s.ctx != nil && s.ctx.Err() != nil {
			return
		}
		x, a, g := c.Start, c.Action, c.Game
		d, ok := deletions[x.Hash]
		if !ok || reported[x.Hash] || duplicate[x.Hash] || a.ID != 8 || !knownActor(x.Guid) || !knownActor(g.Guid) || strings.EqualFold(x.Guid, g.Guid) || x.OtherUser || s.trusted(x.Hash) || cleaner(x.Image) || !userArea(x.Image) {
			continue
		}
		if !drivePath(x.Image) || !strings.HasSuffix(lowerPath(x.Image), ".exe") || !strings.HasSuffix(lowerPath(d.File), ".exe") || folder(x.Image) != folder(d.File) || strings.EqualFold(basename(x.Image), basename(d.File)) {
			continue
		}
		helper, exists := starts[d.Guid]
		if !exists || !validHash(helper.Hash) || s.trusted(helper.Hash) || helper.Hash == x.Hash || !strings.EqualFold(helper.Image, d.Image) || !userArea(d.Image) || cleaner(d.Image) || strings.EqualFold(d.Guid, x.Guid) || strings.EqualFold(d.Guid, g.Guid) {
			continue
		}
		t := parseTime(d.When)
		if d.Record <= a.Record || d.Record <= helper.Record || t.After(time.Now()) || t.Before(parseTime(a.When)) || t.Before(parseTime(helper.When)) || !near(d.When, a.When, 10*time.Minute) || !near(d.When, helper.When, 10*time.Minute) || !near(x.When, a.When, 10*time.Minute) {
			continue
		}
		for _, l := range launches[lowerPath(x.Image)] {
			if l.at.Sub(parseTime(x.When)).Abs() > time.Minute || l.at.After(t) {
				continue
			}
			src := l.source + " + диск + " + sysref(a) + " + " + sysref(d)
			fact := basename(x.Image) + " · удалён " + basename(d.File) + " · SHA-256 " + x.Hash
			s.add(Evidence{History: processHistory(x), Rule: "contact-registry", Facts: []observation{sysFact(a, "thread", x.Image), obs(l.source, "registry", "activity", basename(l.path), stamp(l.at))}, basis: registryContact, Run: g.Record, Time: d.When, Source: src, Tag: "cleanup", Kind: "review", Title: "После обращения к игре удалён файл с тем же хешем под другим именем", Fact: fact, Alternative: "Исходный путь отсутствует. Удалена могла быть отдельная копия при обновлении оверлея. Переименование не установлено."})
			card := s.dossier(x.Image, x.Hash)
			card.review = true
			card.note(d.When, src, "Удаление совпадающего содержимого под другим именем", d.File)
			reported[x.Hash] = true
			break
		}
	}
}
