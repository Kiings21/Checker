package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

type launchRecord struct {
	at                 time.Time
	path, source, hash string
	record             int64
}
type download struct{ At, Domain, Profile string }
type Session struct {
	Start, Source, Game, GUID string
	Before, Activity          []SessionRow
}
type SessionRow struct{ Time, Name, Source, Detail, Hash string }

func programArtifact(v string) bool {
	for _, ext := range []string{".exe", ".dll", ".sys", ".asi", ".msi", ".lnk"} {
		if strings.HasSuffix(strings.ToLower(v), ext) {
			return true
		}
	}
	return false
}
func gameImage(v string) bool { return isGame(v) && !strings.EqualFold(basename(v), "ragemp.exe") }
func sysref(e Event) string   { return fmt.Sprintf("Sysmon %d · №%d", e.ID, e.Record) }
func (s *Scan) timeline() {
	var game Event
	start := s.liveStart
	src, name := "Время создания процесса Windows", s.liveName
	events := append([]Event(nil), s.targetEvents...)
	sort.SliceStable(events, func(i, j int) bool { return events[i].Record < events[j].Record })
	nowTime := time.Now()
	for _, v := range events {
		if v.ID != 1 || v.OtherUser {
			continue
		}
		t := parseTime(v.When)
		if t.IsZero() || t.After(nowTime) {
			continue
		}
		if key, rule, ok := s.keywordHit(basename(v.Image)); s.req.Deep && ok && !s.trusted(v.Hash) {
			s.add(Evidence{v.When, sysref(v), "Запуск с совпадением имени", basename(v.Image) + " · " + key + " · " + rule.Reference, "Имя файла не устанавливает его содержимое и назначение.", "info"})
		}
		if s.req.Deep {
			s.starts = append(s.starts, launchRecord{t, v.Image, "Sysmon 1", v.Hash, v.Record})
		}
		if !gameImage(v.Image) || v.Guid == "" || v.Record <= 0 {
			continue
		}
		if !s.liveStart.IsZero() {
			if !strings.EqualFold(v.Image, s.liveName) || v.PID != s.livePID || t.Sub(s.liveStart).Abs() > 3*time.Second {
				continue
			}
		} else if !start.IsZero() && !t.After(start) {
			continue
		}
		game = v
		start = t
		src = sysref(v)
		name = v.Image
	}
	if s.liveStart.IsZero() && s.req.Deep {
		sort.SliceStable(s.starts, func(i, j int) bool { return s.starts[i].at.After(s.starts[j].at) })
		for _, l := range s.starts {
			if (l.source == "Prefetch" || l.source == "BAM" || l.source == "DAM" || l.source == "UserAssist") && !start.IsZero() {
				continue
			}
			if !gameImage(l.path) || l.at.IsZero() || l.at.After(nowTime) || !l.at.After(start) {
				continue
			}
			if game.Guid != "" && l.at.Sub(start) < 5*time.Second {
				continue
			}
			game = Event{}
			start = l.at
			name = l.path
			src = l.source
			if l.record > 0 {
				src += fmt.Sprintf(" · №%d", l.record)
			} else {
				src += " · ориентировочно"
			}
		}
	}
	if start.IsZero() {
		s.extra("Хронология игры", "Нет времени запуска. Порядок событий не восстановлен.", false)
		if s.req.After {
			s.source("Последний сеанс", "Не найден запуск с идентификатором процесса Sysmon.", false)
		}
		return
	}
	a := &Session{stamp(start), src, basename(name), game.Guid, nil, nil}
	s.r.Session = a
	s.extra("Хронология игры", a.Game+" · "+src, true)
	if s.req.Deep {
		sort.SliceStable(s.starts, func(i, j int) bool { return s.starts[i].at.After(s.starts[j].at) })
		cut := false
		for _, l := range s.starts {
			delta := start.Sub(l.at)
			if delta <= 0 || delta > 30*time.Minute || !strings.HasSuffix(strings.ToLower(l.path), ".exe") {
				continue
			}
			if len(a.Before) >= 200 {
				cut = true
				break
			}
			ref := l.source
			label := "Отметка активности в реестре"
			if l.source == "Prefetch" {
				label = "Системная отметка запуска · владелец неизвестен"
			}
			if l.record > 0 {
				ref += fmt.Sprintf(" · №%d", l.record)
				label = "Запуск процесса"
			} else if l.source == "Windows" {
				label = "Работает на момент проверки"
			}
			a.Before = append(a.Before, SessionRow{stamp(l.at), basename(l.path), ref, label, l.hash})
		}
		s.extra("30 минут до игры", fmt.Sprintf("Записей %d · максимум 200. Источники могут пересекаться.", len(a.Before)), !cut && len(a.Before) > 0)
	}
	origins := map[string]Event{}
	associated := map[string]Event{}
	deleted := map[string]map[string]bool{}
	loads, cut := 0, false
	push := func(row SessionRow) {
		if len(a.Activity) < 1000 {
			a.Activity = append(a.Activity, row)
		} else {
			cut = true
		}
	}
	for _, v := range events {
		t := parseTime(v.When)
		if t.IsZero() || t.After(nowTime) {
			continue
		}
		if v.ID == 1 && !v.OtherUser && v.Guid != "" {
			origins[v.Guid] = v
		}
		if game.Guid == "" || v.Record <= game.Record || t.Before(start) {
			continue
		}
		ref := sysref(v)
		if v.ID == 23 || v.ID == 26 {
			x, ok := associated[v.Hash]
			if !ok || v.Hash == "" || !strings.EqualFold(v.File, firstNonEmpty(x.Module, x.Image)) || parseTime(x.When).After(t) || !near(x.When, v.When, time.Hour) {
				continue
			}
			actor := basename(v.Image)
			push(SessionRow{v.When, basename(v.File), ref, "Удаление · процесс " + actor, v.Hash})
			if v.Guid == "" || v.Image == "" {
				continue
			}
			if deleted[v.Guid] == nil {
				deleted[v.Guid] = map[string]bool{}
			}
			deleted[v.Guid][v.Hash] = true
			if len(deleted[v.Guid]) == 2 {
				s.add(Evidence{v.When, ref, "Один процесс удалил несколько связанных файлов", actor + " · " + v.Guid + " · сеанс " + game.Guid + " · совпали пути и SHA-256. См. хронологию.", "Возможны обновление, карантин или очистка временных файлов. Автоматический характер не установлен.", "info"})
			}
			continue
		}
		if v.ID == 8 || v.ID == 10 {
			if v.TargetGuid != game.Guid || !strings.EqualFold(v.Target, game.Image) || v.Guid == game.Guid || v.Image == "" {
				continue
			}
			label := "Создание потока в игре"
			if v.ID == 10 {
				mask, _ := strconv.ParseUint(v.Access, 0, 32)
				if mask&0x3a == 0 {
					continue
				}
				label = "Доступ к процессу · " + v.Access
			}
			hash := ""
			if x, ok := origins[v.Guid]; ok && strings.EqualFold(x.Image, v.Image) && !parseTime(x.When).After(t) {
				hash = x.Hash
				if hash != "" {
					associated[hash] = x
				}
				label += fmt.Sprintf(" · запуск №%d", x.Record)
			}
			push(SessionRow{v.When, basename(v.Image), ref, label, hash})
			continue
		}
		if v.Guid != game.Guid || !strings.EqualFold(v.Image, game.Image) {
			continue
		}
		switch v.ID {
		case 7:
			if v.Module == "" {
				continue
			}
			if v.Hash != "" {
				loads++
				associated[v.Hash] = v
			}
			if key, rule, ok := s.keywordHit(basename(v.Module)); ok && !s.trusted(v.Hash) {
				s.add(Evidence{v.When, ref, "Совпадение имени загруженного модуля", basename(v.Module) + " · " + key + " · " + rule.Reference + " · " + game.Guid, "Название может совпадать случайно. Проверьте происхождение библиотеки.", "info"})
			}
			push(SessionRow{v.When, basename(v.Module), ref, "Загрузка модуля", v.Hash})
		case 25:
			push(SessionRow{v.When, a.Game, ref, "Изменение образа", ""})
		case 5:
			push(SessionRow{v.When, a.Game, ref, "Завершение процесса", ""})
		}
	}
	s.extra("Связь событий с игрой", fmt.Sprintf("Событий %d · загрузок с хешем %d. Нужен GUID Sysmon 1. Лимит 1000 строк.", len(a.Activity), loads), game.Guid != "" && !cut && loads > 0)
	if s.req.After {
		s.source("Последний сеанс", "Для оценки после выхода нужны запуск и загрузки с хешами для одного GUID игры.", loads > 0 && !cut)
	}
}

func (s *Scan) crossLink() {
	if !s.req.Cross {
		return
	}
	linked := 0
	check := func(h, path, at, source, action string, run bool) {
		d, ok := s.downloads[h]
		if !ok || len(h) != 64 || path == "" || s.trusted(h) {
			return
		}
		if at != "" && (parseTime(at).Before(parseTime(d.At)) || parseTime(at).After(time.Now())) {
			return
		}
		severity := "info"
		if run {
			severity = "review"
		}
		s.add(Evidence{at, d.Profile + " + " + source, action + " · совпал SHA-256", d.Domain + " · загрузка " + d.At + " · " + basename(path) + " · " + h, "Установлено совпадение содержимого. Возможны легитимный файл, зеркало или перенаправление. Это не доказывает применение чита.", severity})
		linked++
	}
	for _, m := range s.r.Modules {
		check(m.Hash, m.Name, m.Last, "Снимок игры", "Файл по пути модуля", true)
	}
	for _, r := range s.old {
		for _, m := range r.Modules {
			if near(m.Last, s.r.Start, time.Duration(s.req.Days)*24*time.Hour) {
				check(m.Hash, m.Name, m.Last, "Снимок "+r.ID, "Файл по прежнему пути модуля", true)
			}
		}
	}
	for p, h := range s.files {
		check(h, p, "", "Диск", "Файл на диске", false)
	}
	for _, v := range s.targetEvents {
		switch v.ID {
		case 1:
			if !v.OtherUser {
				check(v.Hash, v.Image, v.When, sysref(v), "Запуск программы", true)
			}
		case 7:
			if gameImage(v.Image) {
				check(v.Hash, v.Module, v.When, sysref(v), "Загрузка в процесс игры", true)
			}
		case 23, 26:
			if programArtifact(v.File) {
				check(v.Hash, v.File, v.When, sysref(v), "Удаление файла", false)
			}
		}
	}
	s.extra("Связь загрузок по SHA-256", fmt.Sprintf("Хешей с выбранных доменов %d · связей %d", len(s.downloads), linked), len(s.downloads) > 0)
}
