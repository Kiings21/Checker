package main

import (
	"fmt"
	"strings"
	"time"
)

// USN_RECORD_V2 reason bits. A CLOSE can repeat past reasons.
const (
	usnCreate = 0x100
	usnDelete = 0x200
	usnOld    = 0x1000
	usnNew    = 0x2000
	lifeMask  = usnCreate | usnDelete | usnOld | usnNew
)

type life struct {
	old         change
	first, last change
	phase       uint32
}
type lifecycle struct {
	history     []primaryEvent
	first, last change
	drive       string
}

func (s *Scan) cleanup(at time.Time, src, title, fact string) {
	s.add(Evidence{Time: stamp(at), Source: src, Title: title, Fact: fact, Tag: "cleanup", Kind: "info", Alternative: "Возможны обновление игры, карантин, CCleaner или плановое обслуживание. Проверьте время и происхождение файлов."})
}
func (s *Scan) lifetimes(rows []change, now time.Time) { s.volumeLifetimes("", rows, now) }
func (s *Scan) volumeLifetimes(drive string, rows []change, now time.Time) {
	src := strings.TrimSpace("NTFS · USN " + drive)
	pending := map[uint64]life{}
	seen := map[uint64]bool{}
	var batch []time.Time
	peak := 0
	var peakAt time.Time
	for _, v := range rows {
		if v.ref == 0 || v.at.IsZero() || v.at.After(now) || now.Sub(v.at) > time.Duration(s.req.Days)*24*time.Hour {
			delete(pending, v.ref)
			continue
		}
		reason := v.reason & lifeMask
		p := pending[v.ref]
		if reason&usnDelete != 0 && programArtifact(v.name) && !seen[v.ref] {
			seen[v.ref] = true
			if len(batch) > 0 && v.at.Before(batch[len(batch)-1]) {
				batch = nil
			}
			for len(batch) > 0 && v.at.Sub(batch[0]) > time.Minute {
				batch = batch[1:]
			}
			batch = append(batch, v.at)
			if len(batch) > peak {
				peak = len(batch)
				peakAt = v.at
			}
		}
		if reason == usnCreate {
			pending[v.ref] = life{first: v, last: v, phase: reason}
			continue
		}
		delete(pending, v.ref)
		if p.phase == 0 || v.at.Before(p.last.at) || v.at.Sub(p.first.at) > 10*time.Minute {
			continue
		}
		same := strings.EqualFold(v.name, p.last.name)
		switch {
		case reason == usnOld && p.phase == usnCreate && same,
			reason == usnNew && p.phase == usnOld && !same && v.at.Sub(p.last.at) <= time.Minute:
			if reason == usnOld {
				p.old = v
			}
			p.last, p.phase = v, reason
			pending[v.ref] = p
		case reason == usnDelete && p.phase == usnNew && same && programArtifact(p.first.name) && programArtifact(v.name):
			if len(s.cycles) >= 128 {
				if !s.r.Limited {
					s.availability("Цепочки USN", "Достигнут предел 128 цепочек", partial)
				}
				s.r.Limited = true
				continue
			}
			history := journalHistory(drive, p.first, p.old, p.last, v)
			s.cycles = append(s.cycles, lifecycle{history, p.first, v, drive})
			s.add(Evidence{History: history, Time: stamp(v.at), Source: src, Tag: "cleanup", Kind: "info", Alternative: "Возможны обновление, распаковка или карантин.", Title: "Создание, переименование и удаление", Fact: fmt.Sprintf("%s → %s · %s — %s", p.first.name, v.name, stamp(p.first.at), stamp(v.at))})
		}
	}
	if peak >= 10 {
		s.cleanup(peakAt, src, "Группа удалений программ", fmt.Sprintf("Разных файлов за минуту %d", peak))
	}
}
func cleaner(name string) bool {
	switch strings.ToLower(basename(name)) {
	case "ccleaner.exe", "ccleaner64.exe", "bleachbit.exe", "cleanmgr.exe":
		return true
	}
	return false
}
func (s *Scan) cleanerContext() {
	seen := map[string]bool{}
	for _, v := range s.starts {
		if v.at.IsZero() || v.at.After(time.Now()) || !cleaner(v.path) {
			continue
		}
		name := strings.ToLower(basename(v.path))
		if seen[name] {
			continue
		}
		for _, r := range s.r.Runs {
			if near(stamp(v.at), r.Start, 10*time.Minute) {
				s.cleanup(v.at, v.source, "Утилита очистки рядом со стартом игры", name+" · игра "+r.Start)
				seen[name] = true
				break
			}
		}
	}
}
func knownActor(g string) bool { return g != "" && g != "-" && strings.Trim(g, "{}0-") != "" }

// USN has no actor. Require both the observed thread and a different
// deleting process. The hash comes from Sysmon, never from the file name.
func (s *Scan) linkCleanup(contacts []gameContact, events []Event) {
	reported := map[string]bool{}
	defer s.registryRemoval(contacts, events, reported)
	if len(s.cycles) == 0 || !s.req.Journal {
		return
	}
	byHash := map[string][]Event{}
	for _, v := range events {
		if (v.ID == 23 || v.ID == 26) && validHash(v.Hash) && knownActor(v.Guid) && !cleaner(v.Image) && v.Image != "" {
			byHash[v.Hash] = append(byHash[v.Hash], v)
		}
	}
	budget := 250000
	for _, c := range contacts {
		if s.ctx != nil && s.ctx.Err() != nil {
			return
		}
		a, x, g := c.Action, c.Start, c.Game
		if reported[x.Hash] || a.ID != 8 || strings.EqualFold(x.Guid, g.Guid) || !knownActor(x.Guid) || !knownActor(g.Guid) || x.OtherUser || s.trusted(x.Hash) || systemPath(x.Image) || cleaner(x.Image) || !near(a.When, g.When, 10*time.Minute) {
			continue
		}
		for _, d := range byHash[x.Hash] {
			budget--
			if budget < 0 {
				s.availability("Сопоставление USN", "Достигнут предел сопоставлений", partial)
				return
			}
			if parseTime(d.When).After(time.Now()) || strings.EqualFold(d.Guid, x.Guid) || strings.EqualFold(d.Guid, g.Guid) || strings.EqualFold(x.Image, d.Image) || d.Record <= a.Record || !near(d.When, g.When, 10*time.Minute) || parseTime(d.When).Before(parseTime(a.When)) {
				continue
			}
			budget -= len(s.cycles)
			if budget < 0 {
				s.availability("Сопоставление USN", "Достигнут предел сопоставлений", partial)
				return
			}
			var last time.Time
			var history []primaryEvent
			matches := 0
			for _, l := range s.cycles {
				if l.drive != "" && (!strings.HasPrefix(lowerPath(x.Image), lowerPath(l.drive)+"\\") || !strings.HasPrefix(lowerPath(d.File), lowerPath(l.drive)+"\\")) {
					continue
				}
				if strings.EqualFold(l.first.name, basename(x.Image)) && strings.EqualFold(l.last.name, basename(d.File)) && l.last.at.Sub(parseTime(d.When)).Abs() <= 2*time.Second && !parseTime(x.When).Before(l.first.at) && !l.last.at.Before(parseTime(a.When)) {
					last = l.last.at
					history = l.history
					matches++
				}
			}
			if matches == 1 {
				s.add(Evidence{History: append(processHistory(x), history...), Time: d.When, Rule: "contact-removed", Facts: []observation{sysFact(a, "thread", x.Image), obs("USN", "ntfs", "delete", basename(d.File), stamp(last))}, basis: usnContact, Run: g.Record, Source: "USN + Sysmon 1, 8, 23/26", Tag: "cleanup", Title: "После создания потока в игре другой процесс удалил переименованный файл", Fact: basename(x.Image) + " → " + basename(d.File) + " · SHA-256 " + x.Hash + " · " + sysref(a) + " · " + sysref(d), Kind: "review", Alternative: "Возможна замена оверлея или карантин. В USN совпадают имена и время, каталог файла не установлен."})
				reported[x.Hash] = true
				break
			}
		}
	}
}
func (s *Scan) journalContinuity(before, after uint64) {
	if before == after {
		return
	}
	s.r.Limited = true
	s.cleanup(time.Now(), "NTFS · USN", "Идентификатор журнала изменился", "Во время чтения нарушилась непрерывность. Возможны восстановление тома или пересоздание журнала.")
}

// Volatile continuity cursor. Never serialized into a report.
type journalMark struct {
	volume  uint32
	id, end uint64
}

func (s *Scan) checkJournal(mark journalMark, first uint64) {
	s.currentUSN = &mark
	prev := s.priorUSN
	if prev == nil || mark.volume != prev.volume {
		return
	}
	if prev.id != mark.id {
		s.r.Limited = true
		s.cleanup(time.Now(), "NTFS · USN", "Смена журнала между проверками", "Возможны обслуживание, восстановление тома или сброс журнала.")
	} else if prev.end < first || prev.end > mark.end {
		s.r.Limited = true
		s.cleanup(time.Now(), "NTFS · USN", "Пробел в доступной истории", "Предыдущая позиция вне текущего диапазона. Возможна обычная ротация журнала.")
	}
}
