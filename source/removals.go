package main

import (
	"sort"
	"time"
)

// Keep every record. A later delete of a copy must not overwrite an earlier
// deletion, and repeated use of the same path can involve different binaries.
type deleteIndex map[string][]Event

func indexDeletes(events []Event) deleteIndex {
	m := deleteIndex{}
	for _, v := range events {
		if (v.ID == 23 || v.ID == 26) && v.Record > 0 && validHash(v.Hash) && v.File != "" {
			k := fileKey(v.File, v.Hash)
			m[k] = append(m[k], v)
		}
	}
	for _, seq := range m {
		sort.Slice(seq, func(i, j int) bool { return seq[i].Record < seq[j].Record })
	}
	return m
}
func (m deleteIndex) next(path, hash string, prior Event, window time.Duration) (Event, bool) {
	seq := m[fileKey(path, hash)]
	start := parseTime(prior.When)
	if prior.Record <= 0 || start.IsZero() || len(seq) == 0 {
		return Event{}, false
	}
	i := sort.Search(len(seq), func(i int) bool { return seq[i].Record > prior.Record })
	for _, v := range seq[i:] {
		at := parseTime(v.When)
		if !at.Before(start) && at.Sub(start) <= window && !at.After(time.Now()) {
			return v, true
		}
	}
	return Event{}, false
}

// A short-lived program may have removed itself before the first game
// event. Only show self-deletion (same process, path and SHA-256). Time
// proximity alone is context, never proof that it touched the game.
func (s *Scan) preGameRemovals(events, games []Event) {
	if len(games) == 0 {
		return
	}
	starts := map[string]Event{}
	for _, v := range events {
		if s.ctx.Err() != nil {
			return
		}
		if v.Guid == "" || v.Record <= 0 || !validHash(v.Hash) || v.Image == "" || s.trusted(v.Hash) {
			continue
		}
		t := parseTime(v.When)
		if t.IsZero() || t.After(time.Now()) {
			continue
		}
		if v.ID == 1 && !v.OtherUser && !isGame(v.Image) && !systemPath(v.Image) {
			starts[v.Guid] = v
			continue
		}
		if v.ID != 23 && v.ID != 26 {
			continue
		}
		start, ok := starts[v.Guid]
		if !ok || start.Record >= v.Record || start.Hash != v.Hash || lowerPath(start.Image) != lowerPath(v.Image) || lowerPath(v.File) != lowerPath(v.Image) {
			continue
		}
		launch := parseTime(start.When)
		if t.Before(launch) || t.Sub(launch) > 30*time.Minute {
			continue
		}
		for _, g := range games {
			when := parseTime(g.When)
			if g.Record <= v.Record || when.Before(t) || when.Sub(launch) > 30*time.Minute {
				continue
			}
			c := s.dossier(v.File, v.Hash)
			c.note(v.When, sysref(v), "Самоудаление до старта "+basename(g.Image), v.File)
			s.add(Evidence{Facts: []observation{sysFact(start, "process-start", start.Image), sysFact(v, "delete", v.File)}, Time: v.When, Source: sysref(start) + " + " + sysref(v), Tag: "cleanup", Title: "Самоудаление перед запуском игры", Fact: basename(v.File) + " · SHA-256 " + v.Hash + " · запуск игры " + sysref(g), Alternative: "Программа удалила собственный файл. Так могут работать установщики. Связь с игрой по времени не устанавливает вмешательство.", Kind: "info"})
			delete(starts, v.Guid)
			break
		}
	}
}
