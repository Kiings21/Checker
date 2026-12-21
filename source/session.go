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
		if s.req.Deep {
			s.starts = append(s.starts, launchRecord{t, v.Image, "Sysmon 1", v.Hash, v.Record})
		}
		if !gameImage(v.Image) || !knownActor(v.Guid) || v.Record <= 0 {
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
			if (l.source == pcaLog || l.source == "Prefetch" || l.source == "BAM" || l.source == "DAM" || l.source == "UserAssist") && !start.IsZero() {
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
		s.dependent("Хронология игры", "Нет времени запуска. Порядок событий не восстановлен.", false)
		if s.req.After {
			s.source("Последний сеанс", "Нет надёжной отметки запуска в доступной истории. Проверьте выбранный период и источники.", false)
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
			if l.source == "Prefetch" || l.source == pcaLog {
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
		s.counted("30 минут до игры", fmt.Sprintf("Записей %d · максимум 200. Источники могут пересекаться.", len(a.Before)), len(a.Before), !cut)
	}
	windows := lifetimes(events)
	life := windows[game.Guid]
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
			x, ok := associated[fileKey(v.File, v.Hash)]
			if !ok || !validHash(v.Hash) || x.Record >= v.Record || parseTime(x.When).After(t) || !near(x.When, v.When, time.Hour) {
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
				s.add(Evidence{Run: game.Record, Time: v.When, Source: ref, Tag: "cleanup", Title: "Один процесс удалил несколько связанных файлов", Fact: actor + " · " + v.Guid + " · сеанс " + game.Guid + " · совпали пути и SHA-256. См. хронологию.", Alternative: "Возможны обновление, карантин или очистка временных файлов. Автоматический характер не установлен.", Kind: "info"})
			}
			continue
		}
		if life.invalid || (life.stop.ID != 0 && v.ID != 5 && (v.Record >= life.stop.Record || t.After(parseTime(life.stop.When)))) {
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
			if x, ok := origins[v.Guid]; ok && x.Record > 0 && x.Record < v.Record && strings.EqualFold(x.Image, v.Image) && !parseTime(x.When).After(t) {
				hash = x.Hash
				if hash != "" {
					associated[fileKey(v.Image, hash)] = v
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
			if validHash(v.Hash) {
				loads++
				associated[fileKey(v.Module, v.Hash)] = v
			}
			push(SessionRow{v.When, basename(v.Module), ref, "Загрузка модуля", v.Hash})
		case 25:
			push(SessionRow{v.When, a.Game, ref, "Изменение образа", ""})
		case 5:
			push(SessionRow{v.When, a.Game, ref, "Завершение процесса", ""})
		}
	}
	if game.Guid == "" {
		s.dependent("Связь событий с игрой", "Нет идентификатора игрового процесса Sysmon.", false)
	} else {
		s.counted("Связь событий с игрой", fmt.Sprintf("Событий %d · загрузок с хешем %d. Нужен GUID Sysmon 1. Лимит 1000 строк.", len(a.Activity), loads), len(a.Activity), !cut)
	}
	if s.req.After {
		s.source("Последний сеанс", "Для оценки после выхода нужны запуск и загрузки с хешами для одного GUID игры.", loads > 0 && !cut)
	}
}

func (s *Scan) crossLink() {
	if !s.req.Cross {
		return
	}
	windows := lifetimes(s.targetEvents)
	var record int64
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
		b := single
		if record > 0 && validHash(h) && !parseTime(d.At).IsZero() && !parseTime(at).IsZero() && near(d.At, at, 24*time.Hour) {
			b = downloadModule
		}
		s.add(Evidence{Run: record, basis: b, Time: at, Source: d.Profile + " + " + source, Title: action + " · совпал SHA-256", Fact: d.Domain + " · загрузка " + d.At + " · " + basename(path) + " · " + h, Alternative: "Установлено совпадение содержимого. Возможны легитимный файл, зеркало или перенаправление. Это не доказывает применение чита.", Kind: severity})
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
				if windows[v.Guid].contains(v) {
					record = windows[v.Guid].start.Record
				}
				check(v.Hash, v.Module, v.When, sysref(v), "Загрузка в процесс игры", true)
				record = 0
			}
		case 23, 26:
			if programArtifact(v.File) {
				check(v.Hash, v.File, v.When, sysref(v), "Удаление файла", false)
			}
		}
	}
	s.dependent("Связь загрузок по SHA-256", fmt.Sprintf("Хешей с выбранных доменов %d · связей %d", len(s.downloads), linked), len(s.downloads) > 0)
}
