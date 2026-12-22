package main

import (
	"fmt"
	"strings"
	"time"
)

// Parse only $I. Never open the corresponding $R object.
func recycleMeta(b []byte) (string, time.Time) {
	p, t := recycleTarget(b)
	if p == "" {
		return "", t
	}
	return basename(p), t
}
func recycleTarget(b []byte) (string, time.Time) {
	if len(b) < 28 {
		return "", time.Time{}
	}
	t := fileTime(b[16:])
	var path string
	switch le.Uint64(b) {
	case 1:
		if len(b) != 544 {
			return "", time.Time{}
		}
		path = wideText(b[24:])
	case 2:
		n := int(le.Uint32(b[24:]))
		if n < 2 || n > 32768 || 28+n*2 != len(b) || le.Uint16(b[len(b)-2:]) != 0 {
			return "", time.Time{}
		}
		for i := 28; i < len(b)-2; i += 2 {
			if le.Uint16(b[i:]) == 0 {
				return "", time.Time{}
			}
		}
		path = wideText(b[28:])
	}
	if localKey(path) == "" || strings.ContainsRune(path, '�') || !programArtifact(path) || t.IsZero() || strings.ContainsAny(path[2:], ":\r\n") {
		return "", time.Time{}
	}
	return path, t
}
func (s *Scan) pfCoverage(count int, full bool, uptime time.Duration, dir, latest time.Time) {
	if !full {
		return
	}
	if count == 0 && uptime >= 24*time.Hour {
		s.r.Limited = true
		s.cleanup(time.Now(), "Prefetch", "Нет файлов Prefetch при длительной работе Windows", fmt.Sprintf("С момента загрузки прошло %d ч. Возможны политика системы или отключённый SysMain.", int(uptime.Hours())))
	}
	if count > 0 && !latest.IsZero() && dir.After(latest.Add(10*time.Minute)) && !dir.After(time.Now()) && time.Since(dir) <= time.Duration(s.req.Days)*24*time.Hour {
		s.cleanup(dir, "Prefetch", "Каталог менялся после последнего файла PF", "Последнее изменение PF · "+stamp(latest)+". Возможна ротация или изменение других файлов.")
	}
}
func (s *Scan) missingRuns(pf map[string]time.Time, missing map[string]bool) {
	n := 0
	for _, x := range s.starts {
		if x.source != "BAM" && x.source != "DAM" && x.source != "UserAssist" {
			continue
		}
		at, ok := pf[strings.ToLower(basename(x.path))]
		if !ok || !missing[lowerPath(x.path)] || at.Sub(x.at).Abs() > time.Minute {
			continue
		}
		if n >= 20 {
			s.availability("Сопоставление Prefetch", "Достигнут предел 20 совпадений.", partial)
			s.r.Limited = true
			return
		}
		s.cleanup(at, "Prefetch + "+x.source+" + диск", "В истории запусков есть имя отсутствующей программы", basename(x.path)+" · совпали имя и время в пределах минуты. PF может относиться к другой копии.")
		n++
	}
}

// A second deletion may be in the unread tail. Commit a volume only
// once its complete listing and all relevant metadata have been checked.
type binObservation struct {
	target string
	at     time.Time
}

func (s *Scan) acceptBinVolume(rows []binObservation, complete bool) {
	if !complete {
		return
	}
	for _, item := range rows {
		s.retain(item.target, "bin", "Корзина · $I и наличие $R", item.at)
	}
}
