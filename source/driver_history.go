package main

import (
	"fmt"
	"nova/source/internal/catalog"
	"strings"
	"time"
)

// Driver load is machine-wide. Never attribute it to a game by time alone.
func (s *Scan) driverHistory(t Trace) {
	list := s.rules.Drivers
	if len(list) == 0 {
		list = catalog.Builtin.Drivers
	}
	s.r.Stats.Events += int64(len(t.Events))
	valid, hashes := 0, 0
	seen := map[string]bool{}
	for _, v := range t.Events {
		file := strings.ToLower(basename(v.File))
		at := parseTime(v.When)
		if v.ID != 6 || v.Record <= 0 || at.IsZero() || at.After(time.Now()) || !strings.HasSuffix(file, ".sys") || strings.ContainsAny(file, ":\r\n") {
			t.Cut = true
			continue
		}
		valid++
		if validHash(v.Hash) {
			hashes++
		}
		if s.trusted(v.Hash) {
			continue
		}
		_, watch := list[file]
		_, tool := s.rules.Tools[v.Hash]
		_, listed := s.rules.Files[v.Hash]
		d, ok := s.downloads[v.Hash]
		when := parseTime(d.At)
		paired := s.req.Mode == "game" && s.req.Cross && ok && validHash(v.Hash) && !when.IsZero() && !at.Before(when) && at.Sub(when) <= 24*time.Hour
		if !watch && !tool && !listed && !paired {
			continue
		}
		key := file + "|" + v.Hash
		if seen[key] {
			continue
		}
		seen[key] = true
		e := Evidence{Time: v.When, Source: sysref(v), Title: "Загрузка драйвера из списка наблюдения", Kind: "info", Fact: file, Alternative: "Драйвер мог загрузить инструмент диагностики или обновления. Событие относится ко всему ПК. Связь с игроком и игрой не установлена."}
		if validHash(v.Hash) {
			e.Fact += " · SHA-256 " + v.Hash
		}
		if paired {
			e.Source += " + " + d.Profile
			e.Title = "Драйвер совпал с недавней загрузкой по SHA-256"
			e.Fact += " · " + d.Domain + " · " + d.At
			if watch || listed || tool {
				e.basis = driverOrigin
				e.Kind = "review"
			}
		}
		s.add(e)
	}
	s.counted("Загрузка драйверов · Sysmon 6", fmt.Sprintf("Событий %d · с SHA-256 %d. Пустая выборка не подтверждает отсутствие драйверов.", valid, hashes), valid, !t.Cut)
}
