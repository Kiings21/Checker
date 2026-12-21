package main

import (
	"fmt"
	"strings"
	"time"
)

// Candidate rules are deliberately broader than the publication policy.
// Only the combinations validated by the respective collectors can escalate.
// No matching on translated descriptions, counts, filenames or display text.
type basis uint8

const (
	single basis = iota
	usnContact
	registryContact
	archiveContact
	archiveSnapshot
	downloadModule
	hardwareInstall
	driverOrigin
	liveDownload
	processContact
	signedLoad
	defenderMatch
)

type RunResult struct {
	Record                         int64
	Game, Start                    string
	Selected                       bool
	Loads, Confirmed, Review, Info int
}

// Retain the publication priority even when the report has reached its limit.
func (e Evidence) rank() int {
	if e.Kind == "confirmed" && e.basis == signedLoad && e.Run > 0 {
		return 2
	}
	if e.Kind == "review" {
		switch e.basis {
		case usnContact, registryContact, archiveContact, archiveSnapshot, downloadModule, hardwareInstall, driverOrigin, liveDownload, processContact, defenderMatch:
			return 1
		}
	}
	return 0
}

func (r *Report) sessionNote() string {
	if r.Mode != "game" {
		return ""
	}
	for _, v := range r.Results {
		if v.Selected {
			return fmt.Sprintf("Запуск №%d · %s · подтверждений %d · на разбор %d · загрузок DLL и других модулей %d", v.Record, v.Start, v.Confirmed, v.Review, v.Loads)
		}
	}
	for _, v := range r.Runs {
		if v.Record == 0 && v.End != "" && strings.HasPrefix(v.Source, "Security 4688") && strings.Contains(v.Source, "4689") {
			return fmt.Sprintf("Последний парный интервал аудита · %s · %s — %s. Привязка модулей к интервалу не подтверждена.", v.Game, v.Start, v.End)
		}
	}
	return "Привязка к выбранному запуску не установлена"
}

// Use identity, time and record order together. Do not join by the PID alone.
type lifetime struct {
	start, stop Event
	invalid     bool
}

func lifetimes(events []Event) map[string]lifetime {
	out := map[string]lifetime{}
	for _, v := range events {
		if (v.ID != 1 && v.ID != 5) || !gameImage(v.Image) || !knownActor(v.Guid) {
			continue
		}
		l := out[v.Guid]
		if v.ID == 1 {
			l.invalid = l.invalid || l.start.ID != 0 || v.OtherUser
			l.start = v
		} else {
			l.invalid = l.invalid || l.stop.ID != 0
			l.stop = v
		}
		out[v.Guid] = l
	}
	return out
}
func (l lifetime) contains(v Event) bool {
	a, b := parseTime(l.start.When), parseTime(v.When)
	if l.invalid || l.start.Record <= 0 || v.Record <= l.start.Record || v.Guid != l.start.Guid || !strings.EqualFold(v.Image, l.start.Image) || a.IsZero() || b.Before(a) || b.After(time.Now()) {
		return false
	}
	return l.stop.ID == 0 || (v.Record < l.stop.Record && strings.EqualFold(l.stop.Image, v.Image) && !parseTime(l.stop.When).Before(b))
}

func (s *Scan) sessionCoverage(t Trace) {
	if !s.req.After || s.r.Session == nil || s.r.Session.GUID == "" {
		return
	}
	l := lifetimes(t.Events)[s.r.Session.GUID]
	n := 0
	for _, v := range t.Events {
		if v.ID == 7 && v.Module != "" && validHash(v.Hash) && l.contains(v) {
			n++
		}
	}
	if n == 0 {
		s.source("Модули выбранного сеанса", "Не найдено загрузок с SHA-256 для этого запуска. Записи других запусков исключены.", false)
	}
}

// For equal publication priority, keep stronger raw candidates for manual
// inspection. Queuing a candidate never authorizes its publication as proof.
func (e Evidence) queueRank() int {
	if e.Rule != "" && e.Kind == "review" {
		return 9
	}
	n := 3 * e.rank()
	switch e.Kind {
	case "confirmed":
		return n + 2
	case "review":
		return n + 1
	}
	return n
}
