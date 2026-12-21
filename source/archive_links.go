package main

import (
	"strings"
	"time"
)

// Pair the same on-disk bytes across complete observations of one game process.
// A changed path, changed hash, PID reuse or failed enumeration cannot establish persistence.
func (s *Scan) repeatedModule(key string, old moduleFrame, current map[string]string, at string) {
	if !s.req.Memory || old.at == "" || !parseTime(at).After(parseTime(old.at)) || parseTime(old.at).IsZero() {
		return
	}
	for p, h := range current {
		if old.files[p] != h || !validHash(h) || !userArea(p) || s.trusted(h) || gameImage(p) {
			continue
		}
		if s.stable == nil {
			s.stable = map[string]bool{}
		}
		s.stable[key+"|"+fileKey(p, h)] = true
	}
}

func (s *Scan) archiveLinks(contacts []gameContact) {
	if !s.req.Archives || s.req.Mode != "game" || len(s.archiveItems) == 0 {
		return
	}
	// Only whole-file matches qualify. Never use a shared PE code section here.
	index := map[string]archiveItem{}
	for _, a := range s.archiveItems {
		v := a.entry
		if !validHash(v.Hash) || !validHash(v.Code) || s.trusted(v.Hash) {
			continue
		}
		_, strong := s.product(v.Name)
		if strong || v.Features.meaningful() && v.Features.Game {
			index[v.Hash] = a
		}
	}
	seen := map[string]bool{}
	add := func(a archiveItem, path, at, source, title string, run int64) {
		h := a.entry.Hash
		if seen[h] {
			return
		}
		seen[h] = true
		c := s.dossier(path, h)
		c.review = true
		c.note(at, source, title, path)
		rule := "archive-module"
		other := obs(source, "memory", "module", basename(path), at)
		if run > 0 {
			rule = "archive-thread"
			other = obs(source, "evtx", "thread", basename(path), at)
		}
		facts := []observation{obs(a.source, "archive", "content", h, ""), other}
		b := archiveSnapshot
		if run > 0 {
			b = archiveContact
		}
		s.add(Evidence{Run: run, Rule: rule, Facts: facts, basis: b, Time: at, Kind: "review", Title: title, Source: a.source + " + " + source, Fact: basename(a.entry.Name) + " → " + basename(path) + " · совпал SHA-256 " + h, Alternative: "Это может быть модификация, оверлей или средство доступности. Уточните назначение файла и источник архива."})
	}
	if s.req.Memory {
		for _, m := range s.r.Modules {
			a, ok := index[m.Hash]
			if !ok || m.Code != a.entry.Code || m.Samples < 2 || !strings.EqualFold(m.Name, a.entry.Name) || m.Signature == "Valid" {
				continue
			}
			// Different names are already handled by reconcileArtifacts.
			for key, frame := range s.frames {
				if s.incompleteFrame[key] {
					continue
				}
				for p, h := range frame.files {
					if h == m.Hash && strings.EqualFold(basename(p), m.Name) && s.stable[key+"|"+fileKey(p, h)] {
						add(a, m.Name, m.Last, "Снимки игры", "Архивный файл совпал с модулем в двух снимках игры", 0)
					}
				}
			}
		}
	}
	// The caller validated both launch records, user, image paths and the target's lifetime.
	if !s.deepGame() {
		return
	}
	for _, c := range contacts {
		x, g, v := c.Start, c.Game, c.Action
		a, ok := index[x.Hash]
		if !ok || v.ID != 8 || !knownActor(x.Guid) || !knownActor(g.Guid) || strings.EqualFold(g.Guid, x.Guid) || !userArea(x.Image) || cleaner(x.Image) || !near(v.When, x.When, 10*time.Minute) || strings.EqualFold(basename(x.Image), a.entry.Name) {
			continue
		}
		add(a, x.Image, v.When, sysref(x)+" + "+sysref(v), "Переименованная программа из архива создала поток в игре", g.Record)
	}
}
