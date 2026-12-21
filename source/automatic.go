package main

import (
	"fmt"
	"sort"
)

// Sampling is bounded by the other checks. No timers and no operator action.
type liveAudit struct {
	passes, seen, good, regions, miss, modules, enumerationErrors int
	observed                                                      map[string]string
}

func (l *liveAudit) probe(s *Scan, pp map[uint32]string, err error, sample func(uint32) (int, int, int, bool)) {
	if !s.req.Memory || s.ctx.Err() != nil {
		return
	}
	l.passes++
	if err != nil {
		l.enumerationErrors++
	}
	var ids []uint32
	for pid, name := range pp {
		if gameImage(name) {
			ids = append(ids, pid)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	if len(ids) == 0 {
		return
	}
	s.r.Stats.Snapshots++
	for _, pid := range ids {
		if s.ctx.Err() != nil {
			return
		}
		r, m, n, ok := sample(pid)
		l.regions += r
		l.miss += m
		l.modules += n
		l.seen++
		if ok && n > 0 {
			l.good++
		}
	}
}
func (l *liveAudit) finalize(s *Scan) {
	s.r.Stats.Regions = int64(l.regions)
	s.req.After = l.seen == 0
	switch {
	case !s.req.Memory:
		s.r.GameState = "Память исключена из проверки · анализ истории"
		s.availability("Память и модули игры", "Отключено в настройках проверки.", notApplicable)
	case l.seen == 0 && (l.passes == 0 || l.enumerationErrors > 0):
		s.r.GameState = "Не удалось надёжно определить состояние игры · анализ истории"
		s.source("Список процессов", "Windows не предоставила полный список. Проверка истории продолжена.", false)
	case l.seen == 0:
		s.r.GameState = "Игра не обнаружена · анализ истории"
		s.availability("Память и модули игры", fmt.Sprintf("Проверок списка процессов %d. GTA5.exe и ragemp_v.exe не найдены.", l.passes), notApplicable)
	default:
		s.r.GameState = "Игра обнаружена · снимки и история"
		detail := fmt.Sprintf("Процессов проверено с повторами %d · полных снимков процессов %d · областей %d · пропусков чтения %d · модулей с повторами %d · ошибок списка %d", l.seen, l.good, l.regions, l.miss, l.modules, l.enumerationErrors)
		ok := l.good == l.seen && l.enumerationErrors == 0
		if !ok {
			switch {
			case l.modules == 0:
				detail = "Не удалось получить список модулей игры. " + detail
			case l.miss > 0:
				detail = "Часть памяти игры недоступна. " + detail
			default:
				detail = "Не все снимки процесса удалось прочитать полностью. " + detail
			}
		}
		s.source("Память и модули игры", detail, ok)
		if !ok && (l.modules > 0 || l.good > 0 || l.regions > 0) {
			s.r.Sources[len(s.r.Sources)-1].State = partial
		}
	}
}
