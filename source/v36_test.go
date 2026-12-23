package main

import (
	"encoding/json"
	"fmt"
	"nova/source/internal/catalog"
	"strings"
	"testing"
	"time"
)

func Test36PeriodAndSelectedRun(t *testing.T) {
	for _, variant := range []string{"old", "current", "otherUser", "duplicate", "late", "badTime", "future", "unknown", "noPublisher", "noHash"} {
		t.Run(variant, func(t *testing.T) {
			s := automaticSample()
			s.req.After = true
			t0 := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
			at := func(n int) string { return stamp(t0.Add(time.Duration(n) * time.Minute)) }
			path := `C:\Users\private\GTA5.exe`
			g := "{12345678-1000-4000-8000-000000000001}"
			a := Event{ID: 1, Record: 1, Guid: g, Hash: gameHash, Image: path, When: at(0)}
			b := Event{ID: 7, Record: 2, Guid: g, Hash: h, Image: path, Module: `C:\Users\private\lab.dll`, When: at(1)}
			z := Event{ID: 5, Record: 3, Guid: g, Image: path, When: at(2)}
			second := Event{ID: 1, Record: 4, Image: path, Hash: gameHash, Guid: "new", When: at(10)}
			switch variant {
			case "current":
				b.Guid = "new"
				b.When = at(11)
				b.Record = 5
			case "otherUser":
				a.OtherUser = true
			case "late":
				b.Record = 5
				b.When = at(15)
			case "badTime":
				b.When = "bad"
			case "future":
				b.When = at(120)
				z.When = at(121)
			case "unknown":
				b.Guid = "-"
				a.Guid = "-"
			case "noPublisher":
				s.r.Publisher = ""
			case "noHash":
				b.Hash = ""
			}
			s.targetEvents = []Event{b, second, a, z}
			if variant == "duplicate" {
				s.targetEvents = append(s.targetEvents, a)
			}
			tr := Trace{Events: s.targetEvents}
			s.analyze(tr)
			s.timeline()
			s.sessionCoverage(tr)
			s.investigations()
			s.publish(false)
			r := s.r
			if (r.Status == red) != (variant == "old" || variant == "current") {
				t.Fatal(r.Status, r.Evidence)
			}
			if variant == "old" || variant == "current" {
				if len(r.Results) != 2 || !r.Results[0].Selected || r.Results[0].Record != 4 || r.Results[1].Record != 1 || r.Results[0].Confirmed+r.Results[1].Confirmed != 1 || (r.Results[0].Confirmed == 1) != (variant == "current") {
					t.Fatal(r.Results)
				}
				if variant == "old" && (!r.Limited || !strings.Contains(strings.Join(r.Summary, " "), "подтверждений 0")) {
					t.Fatal(r.Summary)
				}
			}
			raw, _ := json.Marshal(r)
			if strings.Contains(string(raw), "private") || strings.Contains(string(raw), g) {
				t.Fatal("identity leak")
			}
		})
	}
}
func Test36ContextOnly(t *testing.T) {
	s := automaticSample()
	s.r.Publisher = ""
	s.rules = catalog.Builtin
	s.source("base", "", true)
	s.analyze(Trace{Events: []Event{{ID: 25, Record: 71, Guid: "g", Image: "GTA5.exe", When: now()}}})
	s.add(Evidence{Source: "single", Title: "single", Kind: "review"})
	s.add(Evidence{Source: "invalid", Title: "untrusted", Kind: "confirmed"})
	s.publish(false)
	if !s.r.Limited || s.r.Status != "" || len(s.r.Evidence) != 3 {
		t.Fatal(s.r)
	}
	for _, v := range s.r.Evidence {
		if v.Kind != "info" || v.Alternative == "" {
			t.Fatal(v)
		}
	}
}
func Test36LiveOrigin(t *testing.T) {
	for _, test := range []string{"match", "overlay", "access", "stale", "future", "missingHash", "partial", "pid", "trusted", "off", "changed", "single", "latePartial"} {
		t.Run(test, func(t *testing.T) {
			s := automaticSample()
			s.req.Cross = test != "off"
			s.req.Archives = false
			s.rules = catalog.Builtin
			s.r.Publisher = ""
			p := `c:\users\private\appdata\lab.dll`
			start := time.Now().Add(-3 * time.Minute)
			at := stamp(start.Add(-time.Hour))
			m := Module{Name: "lab.dll", First: stamp(start), Last: stamp(start.Add(time.Minute)), Hash: h, Code: gameHash, Signature: "NotSigned", Samples: 2}
			switch test {
			case "overlay":
				m.Signature = "Valid"
			case "access":
				m.Signature = "Unavailable"
			case "stale":
				at = stamp(start.Add(-25 * time.Hour))
			case "future":
				at = now()
			case "missingHash":
				m.Code = ""
			case "trusted":
				s.rules.Trusted = map[string]catalog.Entry{h: {}}
			case "single":
				m.Samples = 1
			}
			s.downloads = map[string]download{h: {at, "example.invalid", "lab"}}
			s.r.Modules = []Module{m}
			s.moduleIndex = map[string]int{p + "|" + h: 0}
			s.compareFrames("1", m.First, map[string]string{p: h}, true)
			key, next := "1", h
			if test == "pid" {
				key = "2"
			}
			if test == "changed" {
				next = gameHash
			}
			if test == "partial" {
				s.compareFrames(key, m.First, nil, false)
			}
			s.compareFrames(key, m.Last, map[string]string{p: next}, true)
			if test == "latePartial" {
				s.compareFrames(key, now(), nil, false)
			}
			s.liveOrigins()
			s.publish(false)
			if (s.r.Status == yellow) != (test == "match") {
				t.Fatal(s.r.Status, s.r.Evidence)
			}
		})
	}
}
func Test36DriverHistory(t *testing.T) {
	for _, test := range []string{"pair", "name", "repeat", "wrong", "old", "bad", "off", "dma", "trust", "unlisted", "cut"} {
		t.Run(test, func(t *testing.T) {
			s := automaticSample()
			s.req.Cross = test != "off"
			s.rules = catalog.Builtin
			s.r.Publisher = ""
			s.rules.Drivers = map[string]catalog.Entry{"lab.sys": {}}
			if test == "dma" {
				s.req.Mode = "dma"
				s.r.Mode = "dma"
				s.req.Cross = false
			}
			v := Event{ID: 6, File: `C:\Users\private\lab.sys`, Hash: h, When: now(), Record: 4}
			d := download{stamp(time.Now().Add(-time.Hour)), "example.invalid", "profile"}
			if test == "old" {
				d.At = stamp(time.Now().Add(-26 * time.Hour))
			}
			if test == "unlisted" {
				v.File = "other.sys"
			}
			if test == "wrong" {
				v.Hash = gameHash
			}
			if test == "bad" {
				v.When = "unknown"
			}
			if test == "trust" {
				s.rules.Trusted = map[string]catalog.Entry{h: {}}
			}
			if test != "name" {
				s.downloads = map[string]download{h: d}
			}
			tr := Trace{Events: []Event{v}, Cut: test == "cut"}
			if test == "repeat" {
				tr.Events = append(tr.Events, v)
			}
			s.driverHistory(tr)
			s.publish(false)
			if (s.r.Status == yellow) != (test == "pair" || test == "repeat" || test == "cut") || len(s.r.Evidence) > 1 || strings.Contains(fmt.Sprint(s.r.Evidence), "private") {
				t.Fatal(s.r.Evidence)
			}
			if test == "cut" && !s.r.Limited {
				t.Fatal("truncated")
			}
		})
	}
}
func Test36Volumes(t *testing.T) {
	for _, disk := range []string{"D:", "C:", "split", "wrongEnd"} {
		t.Run(disk, func(t *testing.T) {
			s := automaticSample()
			s.req.Journal = true
			t0 := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
			at := func(n int) time.Time { return t0.Add(time.Duration(n) * time.Second) }
			x := Event{ID: 1, Record: 1, When: stamp(at(1)), Guid: "a", Image: `D:\Users\private\x.exe`, Hash: h}
			g := Event{ID: 1, Record: 2, When: stamp(at(2)), Guid: "b", Image: "GTA5.exe"}
			a := Event{ID: 8, Record: 3, When: stamp(at(3)), Guid: "a", Image: x.Image, Target: g.Image, TargetGuid: "b"}
			d := Event{ID: 26, Record: 4, When: stamp(at(6)), Guid: "c", Image: "helper.exe", File: `D:\Users\private\y.exe`, Hash: h}
			seq := []change{{1, 7, usnCreate, "x.exe", at(0)}, {2, 7, usnOld, "x.exe", at(4)}, {3, 7, usnNew, "y.exe", at(5)}, {4, 7, usnDelete, "y.exe", at(6)}}
			switch disk {
			case "split":
				s.volumeLifetimes("C:", seq[:2], time.Now())
				s.volumeLifetimes("D:", seq[2:], time.Now())
			case "wrongEnd":
				d.File = `C:\Users\private\y.exe`
				s.volumeLifetimes("D:", seq, time.Now())
			default:
				s.volumeLifetimes(disk, seq, time.Now())
			}
			s.targetEvents = []Event{x, g, a, d}
			s.investigations()
			s.publish(false)
			if (s.r.Status == yellow) != (disk == "D:") {
				t.Fatal(s.r.Evidence)
			}
		})
	}
}

func Test36IndependentContact(t *testing.T) {
	for _, variant := range []string{"pca", "memory", "closed", "other", "wrongPID", "oneLog", "trusted", "reversed", "unknown"} {
		t.Run(variant, func(t *testing.T) {
			s := automaticSample()
			s.rules = catalog.Builtin
			s.r.Publisher = ""
			start := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
			path := `C:\Users\private\helper.exe`
			game := `D:\Games\GTA5.exe`
			a := Event{ID: 1, Record: 1, Image: game, Guid: "game", When: stamp(start), PID: "12"}
			b := Event{ID: 1, Record: 2, Image: path, Guid: "app", When: stamp(start), Hash: h}
			x := Event{ID: 10, Record: 3, Guid: b.Guid, Image: path, Target: game, TargetGuid: a.Guid, PID: "12", Access: "0x28", When: stamp(start.Add(time.Second))}
			y := x
			y.ID = 8
			y.Record = 4
			y.When = stamp(start.Add(2 * time.Second))
			s.liveStart = start
			s.liveName = game
			s.livePID = "12"
			if variant == "memory" || variant == "wrongPID" || variant == "closed" {
				s.private = map[string][]time.Time{"12": {start.Add(3 * time.Second)}}
			} else if variant != "oneLog" {
				s.activeSources = map[string]bool{lowerPath(path): true}
			}
			switch variant {
			case "other":
				b.OtherUser = true
			case "trusted":
				s.rules.Trusted = map[string]catalog.Entry{h: {}}
			case "wrongPID":
				s.livePID = "77"
			case "reversed":
				y.Record = 3
			case "unknown":
				b.Hash = ""
			}
			tr := Trace{Events: []Event{a, b, x, y}}
			if variant == "closed" {
				tr.Events = append(tr.Events, Event{ID: 5, Record: 5, Image: game, Guid: a.Guid, When: stamp(start.Add(5 * time.Second))})
			}
			s.analyze(tr)
			s.publish(false)
			if (s.r.Status == yellow) != (variant == "pca" || variant == "memory") {
				t.Fatal(s.r.Evidence)
			}
		})
	}
}
func Test36SaturatedReport(t *testing.T) {
	s := automaticSample()
	for i := 0; i < 500; i++ {
		s.add(Evidence{Kind: "review", Title: fmt.Sprint(i)})
	}
	s.add(Evidence{Kind: "review", Title: "linked", basis: archiveContact, Run: 24})
	s.publish(false)
	if s.r.Status != yellow || !s.r.Limited || len(s.r.Evidence) != 500 {
		t.Fatal(s.r.Status)
	}
}
