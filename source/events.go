package main

import (
	"fmt"

	"strings"
	"time"
)

type Event struct {
	ParentImage, ParentGuid                                                         string
	OtherUser                                                                       bool
	ID                                                                              int
	Record                                                                          int64
	When, PID, Image, Hash, Guid, Target, TargetGuid, Access, File, Module, Channel string
}
type Trace struct {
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
	games := map[string]Event{}
	s.r.Stats.Events += int64(len(t.Events))
	s.chain(t.Events)
	changes := []Event{}
	deletions := map[string]Event{}
	for _, v := range t.Events {
		if v.ID == 1 && !v.OtherUser && isGame(v.Image) && v.Guid != "" {
			if _, ok := s.rules.Games[v.Hash]; ok {
				games[v.Guid] = v
			}
		}
		if (v.ID == 23 || v.ID == 26) && v.File != "" {
			deletions[strings.ToLower(v.File)] = v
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
			s.match(v.Hash, src, v.When, "Запуск процесса", fmt.Sprintf("GUID %s", v.Guid), false)
		case 7:
			if !isGame(v.Image) {
				continue
			}
			g, ok := games[v.Guid]
			a, e := time.Parse(time.RFC3339, g.When)
			b, f := time.Parse(time.RFC3339, v.When)
			proof := ok && e == nil && f == nil && !a.After(b) && strings.EqualFold(v.Image, g.Image) && g.Record > 0 && g.Record < v.Record && g.Hash != v.Hash && strings.HasSuffix(strings.ToLower(strings.ReplaceAll(v.Image, "\\", "/")), "/gta5.exe")
			detail := "GUID " + v.Guid
			if proof {
				detail += fmt.Sprintf(" · запуск №%d · игра SHA-256 %s", g.Record, g.Hash)
			}
			s.match(v.Hash, src, v.When, "Загрузка модуля в игровой процесс", detail, proof)
			if x, ok := deletions[strings.ToLower(v.Module)]; ok && near(v.When, x.When, 24*time.Hour) && !parseTime(x.When).Before(parseTime(v.When)) && x.Record > v.Record && v.Hash != "" && v.Hash == x.Hash {
				s.add(Evidence{x.When, src + fmt.Sprintf(" + удаление №%d", x.Record), "Модуль удалён после загрузки", "SHA-256 " + v.Hash + " · загрузка " + v.When, "Временный модуль, обновление клиента или действие антивируса.", "info"})
			}
		case 25:
			if isGame(v.Image) {
				s.add(Evidence{v.When, src, "Sysmon зарегистрировал изменение образа", v.Guid, "Защитное ПО или совместимость клиента.", "review"})
			}
		case 23, 26:
			s.match(v.Hash, src, v.When, "Удаление файла", "Хеш из события удаления", false)
		}
	}
	s.clears(changes)
	s.extra("События игры", fmt.Sprintf("Найдено %d событий, относящихся к игровым процессам", gameEvents), gameEvents > 0)
	if t.Cut {
		s.extra("Лимит событий", "Выборка обрезана", false)
	}
}

func (s *Scan) clears(changes []Event) {
	for _, v := range changes {
		if v.ID == 104 && !strings.Contains(strings.ToLower(v.Channel), "sysmon") && !strings.EqualFold(v.Channel, "Security") {
			continue
		}
		s.add(Evidence{v.When, fmt.Sprintf("Windows %d · №%d", v.ID, v.Record), "Очистка журнала", "Возможна потеря событий проверки", "Регламентное обслуживание или работа администратора. Причина очистки неизвестна.", "info"})
		if s.req.After && strings.Contains(strings.ToLower(v.Channel), "sysmon") {
			s.source("Непрерывность Sysmon", "Записи игры могли быть утрачены", false)
		} else {
			s.extra("Непрерывность журналов", "Зафиксирована очистка", false)
		}
	}
}
