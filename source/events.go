package main

import (
	"fmt"

	"strings"
	"time"
)

type Event struct {
	Original, ParentImage, ParentGuid                                               string
	OtherUser                                                                       bool
	ID                                                                              int
	Record                                                                          int64
	When, PID, Image, Hash, Guid, Target, TargetGuid, Access, File, Module, Channel string
}
type Trace struct {
	Recovered    int
	RetryError   bool
	Events       []Event
	Cut, Missing bool
	Oldest       string
}

func near(a, b string, span time.Duration) bool {
	x, e := time.Parse(time.RFC3339, a)
	y, f := time.Parse(time.RFC3339, b)
	return e == nil && f == nil && x.Sub(y).Abs() <= span
}
func (s *Scan) analyze(t Trace) {
	windows := lifetimes(t.Events)
	games := map[string]Event{}
	s.r.Stats.Events += int64(len(t.Events))
	deletions := indexDeletes(t.Events)
	s.chain(t.Events, deletions)
	changes := []Event{}
	ended := map[string]Event{}
	for _, v := range t.Events {
		if v.ID == 1 && !v.OtherUser && isGame(v.Image) && v.Guid != "" {
			if _, ok := s.rules.Games[v.Hash]; ok {
				games[v.Guid] = v
			}
		}
		if v.ID == 5 && gameImage(v.Image) && v.Guid != "" {
			ended[v.Guid] = v
		}
		if v.ID == 104 || v.ID == 1102 {
			changes = append(changes, v)
		}
	}
	gameEvents := 0
	for _, v := range t.Events {
		src := fmt.Sprintf("Sysmon %d · №%d", v.ID, v.Record)
		if isGame(v.Image) || isGame(v.Target) {
			gameEvents++
		}
		switch v.ID {
		case 1:
			if v.OtherUser {
				continue
			}
			if s.req.Deep {
				s.nameSignal(v.Image, v.Original, v.Hash, v.When, src)
			}
			s.match(v.Hash, src, v.When, "Запуск процесса", fmt.Sprintf("GUID %s", v.Guid), false)
		case 7:
			if !isGame(v.Image) {
				continue
			}
			s.nameSignal(v.Module, v.Original, v.Hash, v.When, src)
			g, ok := games[v.Guid]
			a, e := time.Parse(time.RFC3339, g.When)
			b, f := time.Parse(time.RFC3339, v.When)
			var record int64
			if windows[v.Guid].contains(v) {
				record = windows[v.Guid].start.Record
			}
			proof := record > 0 && ok && e == nil && f == nil && !a.After(b) && strings.EqualFold(v.Image, g.Image) && g.Record > 0 && g.Record < v.Record && g.Hash != v.Hash && strings.HasSuffix(strings.ToLower(strings.ReplaceAll(v.Image, "\\", "/")), "/gta5.exe")
			if exit, exists := ended[v.Guid]; exists && strings.EqualFold(exit.Image, g.Image) && (exit.Record <= v.Record || parseTime(exit.When).Before(b)) {
				proof = false
			}
			detail := "GUID " + v.Guid
			if proof {
				detail += fmt.Sprintf(" · запуск №%d · игра SHA-256 %s", g.Record, g.Hash)
			}
			// Persist no raw path. An unnamed module cannot establish a publishable link.
			link := record
			if strings.TrimSpace(v.Module) == "" {
				link = 0
			}
			s.matchRun(v.Hash, src, v.When, "Загрузка модуля в игровой процесс", detail, proof, link)
			if x, ok := deletions.next(v.Module, v.Hash, v, 24*time.Hour); ok {
				s.add(Evidence{Run: record, Time: x.When, Source: src + fmt.Sprintf(" + удаление №%d", x.Record), Tag: "cleanup", Title: "Модуль удалён после загрузки", Fact: "SHA-256 " + v.Hash + " · загрузка " + v.When, Alternative: "Временный модуль, обновление клиента или действие антивируса.", Kind: "info"})
			}
		case 25:
			if isGame(v.Image) {
				var record int64
				if windows[v.Guid].contains(v) {
					record = windows[v.Guid].start.Record
				}
				s.add(Evidence{Run: record, Time: v.When, Source: src, Title: "Sysmon зарегистрировал изменение образа", Fact: v.Guid, Alternative: "Защитное ПО или совместимость клиента.", Kind: "info"})
			}
		case 23, 26:
			if s.req.Deep {
				s.nameSignal(v.File, "", v.Hash, v.When, src)
			}
			s.match(v.Hash, src, v.When, "Удаление файла", "Хеш из события удаления", false)
		}
	}
	s.clears(changes)
	s.dependent("События игры", fmt.Sprintf("Найдено %d событий, относящихся к игровым процессам", gameEvents), gameEvents > 0)
	if t.Cut {
		s.extra("Лимит событий", "Выборка обрезана", false)
	}
}

func (s *Scan) clears(changes []Event) {
	for _, v := range changes {
		if v.ID != 104 && v.ID != 1102 {
			continue
		}
		channel := "другой журнал"
		switch {
		case v.ID == 1102 || strings.EqualFold(v.Channel, "Security"):
			channel = "Security"
		case strings.EqualFold(v.Channel, "Microsoft-Windows-Sysmon/Operational"):
			channel = "Sysmon"
		case strings.EqualFold(v.Channel, "System"):
			channel = "System"
		}
		s.add(Evidence{Tag: "cleanup", Time: v.When, Source: fmt.Sprintf("Windows %d · №%d", v.ID, v.Record), Title: "Очистка журнала", Fact: channel + " · возможна потеря событий проверки", Alternative: "Регламентное обслуживание или работа администратора. Причина очистки неизвестна.", Kind: "info"})
		if s.req.After && strings.Contains(strings.ToLower(v.Channel), "sysmon") {
			s.source("Непрерывность Sysmon", "Записи игры могли быть утрачены", false)
		} else {
			s.extra("Непрерывность журналов", "Зафиксирована очистка", false)
		}
	}
}
