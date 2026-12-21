package main

import (
	"encoding/json"
	"fmt"
	"nova/source/internal/catalog"
	"strings"
	"testing"
	"time"
)

func regTime(offset int) string {
	return stamp(time.Now().Truncate(time.Hour).Add(-3*time.Hour + time.Duration(offset)*time.Second))
}
func regScan() *Scan {
	s := game31()
	s.beginRegistry(RegistryFrame{regTime(0), map[string]int{"UserAssist": 100, "PCA": 100, "MUICache": 6}})
	return s
}
func regSession(n int, name string) []Event {
	base := int64(n * 100)
	g, x := fmt.Sprint("game", n), fmt.Sprint("src", n)
	return []Event{
		{ID: 1, Record: base + 1, Guid: g, When: regTime(60 * n), Image: "C:/Games/GTA5.exe"},
		{ID: 1, Record: base + 2, Guid: x, When: regTime(60*n + 1), Image: "C:/private/" + name, Hash: h},
		{ID: 8, Record: base + 3, Guid: x, When: regTime(60*n + 2), Image: "C:/private/" + name, Target: "C:/Games/GTA5.exe", TargetGuid: g},
	}
}
func regLog(n int) registryLog {
	l := registryLog{Read: n}
	for i := 0; i < n; i++ {
		l.Events = append(l.Events, regRemoval{Record: int64(10 + i), When: regTime(3 + i), Guid: "src0", Image: "c:/PRIVATE/test.exe", Store: []string{"UserAssist", "PCA"}[i%2], Action: "DeleteValue"})
	}
	return l
}
func Test32Snapshots(t *testing.T) {
	for _, tc := range []struct {
		name   string
		counts map[string]int
		drops  int
	}{
		{"missing", map[string]int{}, 0},
		{"one unavailable", map[string]int{"UserAssist": 99, "MUICache": 0}, 0},
		{"empty", map[string]int{"UserAssist": 0}, 1},
		{"small drift", map[string]int{"PCA": 97}, 0},
		{"threshold", map[string]int{"UserAssist": 25, "PCA": 26}, 1},
		{"two drops", map[string]int{"PCA": 3, "UserAssist": 10}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := regScan()
			s.endRegistry(RegistryFrame{regTime(1), tc.counts})
			s.r.finish(false)
			if s.r.Registry.Drops != tc.drops || s.r.Status != green || (len(s.r.Evidence) > 0) != (tc.drops > 0) {
				t.Fatal(s.r)
			}
		})
	}
}
func Test32Previous(t *testing.T) {
	tm := time.Now().Truncate(time.Second)
	var list []Report
	for _, tc := range []struct {
		mode   string
		cancel bool
		hours  int
	}{{"game", false, -1}, {"game", true, 1}, {"dma", false, 2}, {"game", false, 25}, {"game", false, 3}} {
		list = append(list, Report{Mode: tc.mode, Cancelled: tc.cancel, Registry: &RegistryAudit{End: &RegistryFrame{stamp(tm.Add(-time.Duration(tc.hours) * time.Hour)), map[string]int{"PCA": 300}}}})
	}
	if priorCounts(list[:4], tm, 1) != nil {
		t.Fatal("unusable baseline")
	}
	s := game31()
	s.priorRegistry = priorCounts(list, tm, 1)
	s.beginRegistry(RegistryFrame{stamp(tm), map[string]int{"PCA": 5}})
	s.r.finish(false)
	if s.r.Registry.Drops != 1 || s.r.Status != green || !strings.Contains(s.r.Evidence[0].Fact, "С прошлого отчёта") {
		t.Fatal(s.r)
	}
}
func Test32OptOut(t *testing.T) {
	for _, mode := range []string{"game", "dma"} {
		s := game31()
		s.req.Mode = mode
		s.req.Deep = mode == "dma"
		s.beginRegistry(RegistryFrame{})
		s.acceptRegEvents(regLog(10))
		s.endRegistry(RegistryFrame{})
		s.targetEvents = append(regSession(0, "a.exe"), regSession(1, "b.exe")...)
		s.investigations()
		s.r.finish(false)
		b, _ := json.Marshal(s.r)
		if strings.Contains(string(b), "\"Registry\"") || len(s.regEvents) > 0 || s.r.Status != green {
			t.Fatal(string(b))
		}
	}
}
func Test32RegLink(t *testing.T) {
	for _, tc := range []struct {
		name           string
		bursts, linked int
	}{
		{"thread", 1, 1}, {"write", 1, 1}, {"read", 1, 0}, {"unknown hash", 1, 0}, {"trusted", 1, 0}, {"no process", 1, 0},
		{"wrong target", 1, 0}, {"wrong source", 1, 0}, {"other account", 1, 0}, {"before", 1, 0}, {"record order", 1, 0},
		{"late", 1, 0}, {"different path", 1, 0}, {"different instance", 1, 0}, {"separate actors", 0, 0}, {"spaced", 0, 0},
		{"one family", 0, 0}, {"two roots", 1, 1}, {"only values", 0, 0}, {"after exit contact", 1, 0}, {"duplicate", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := regScan()
			s.targetEvents = regSession(0, "test.exe")
			l := regLog(6)
			switch tc.name {
			case "write", "read":
				s.targetEvents[2].ID = 10
				s.targetEvents[2].Access = "0x28"
				if tc.name == "read" {
					s.targetEvents[2].Access = "0x10"
				}
			case "trusted":
				s.rules.Trusted = map[string]catalog.Entry{h: {Name: "overlay"}}
			case "unknown hash":
				s.targetEvents[1].Hash = ""
			case "no process":
				s.targetEvents = nil
			case "wrong target":
				s.targetEvents[2].TargetGuid = "another"
			case "wrong source":
				s.targetEvents[2].Guid = "another"
			case "other account":
				s.targetEvents[1].OtherUser = true
			case "before":
				s.targetEvents[2].When = regTime(10)
			case "record order":
				s.targetEvents[2].Record = 16
			case "after exit contact":
				exit := s.targetEvents[0]
				exit.ID = 5
				exit.Record = 3
				exit.When = regTime(1)
				s.targetEvents[2].Record = 4
				s.targetEvents = append(s.targetEvents, exit)
			case "duplicate":
				l.Events[5] = l.Events[4]
			case "two roots", "only values":
				l = regLog(2)
			case "spaced":
				l.Events[5].When = regTime(130)
			}
			for i := range l.Events {
				v := &l.Events[i]
				switch tc.name {
				case "late":
					v.When = regTime(2000 + i)
				case "one family":
					v.Store = "UserAssist"
				case "different path":
					v.Image = "D:/test.exe"
				case "different instance":
					v.Guid = "another"
				case "separate actors":
					if i > 2 {
						v.Guid = "another"
					}
				case "two roots":
					v.Action = "DeleteKey"
					v.Root = true
				}
			}
			s.acceptRegEvents(l)
			s.investigations()
			s.r.finish(false)
			a := s.r.Registry
			b, _ := json.Marshal(s.r)
			if a.Bursts != tc.bursts || a.Linked != tc.linked || s.r.Status == red || (s.r.Status == yellow) != (tc.linked > 0) || strings.Contains(strings.ToLower(string(b)), "private") {
				t.Fatal(a, string(b))
			}
		})
	}
}
func Test32InvalidEvents(t *testing.T) {
	s := regScan()
	l := regLog(6)
	l.Events[0].Action = "CreateKey"
	l.Events[1].When = stamp(time.Now().Add(time.Hour))
	l.Events[2].When = stamp(time.Now().Add(-220 * time.Hour))
	l.Events[3].Store = "unknown"
	l.Events[4].Record = -1
	l.Events[5].Root = true
	s.acceptRegEvents(l)
	s.investigations()
	if len(s.regEvents) != 0 || !s.r.Registry.LogPartial || s.r.Registry.Bursts != 0 {
		t.Fatal(s.r)
	}
}
func Test32CrossSession(t *testing.T) {
	for _, tc := range []string{"renamed", "same name", "different hash", "trusted", "read", "other user", "same process", "same game", "overlap", "disabled"} {
		t.Run(tc, func(t *testing.T) {
			s := regScan()
			a, b := regSession(0, "first.exe"), regSession(1, "last.exe")
			switch tc {
			case "same name":
				b = regSession(1, "FIRST.EXE")
			case "different hash":
				b[1].Hash = gameHash
			case "trusted":
				s.rules.Trusted = map[string]catalog.Entry{h: {Name: "overlay"}}
			case "read":
				b[2].ID = 10
				b[2].Access = "0x10"
			case "other user":
				a[1].OtherUser = true
			case "same process":
				b[1].Guid = a[1].Guid
				b[2].Guid = a[1].Guid
			case "same game":
				b[0].Guid = a[0].Guid
				b[2].TargetGuid = a[0].Guid
			case "overlap":
				b[0].When = regTime(1)
			case "disabled":
				s.req.Deep = false
			}
			s.targetEvents = append(b, a...)
			s.investigations()
			s.r.finish(false)
			if (s.r.Status == yellow) != (tc == "renamed") || s.r.Status == red {
				t.Fatal(tc, s.r)
			}
		})
	}
}

func Test32SinglePCA(t *testing.T) {
	for _, variant := range []string{"own", "different path", "not PCA", "missing hash", "late", "wrong actor", "no game"} {
		t.Run(variant, func(t *testing.T) {
			s := regScan()
			s.targetEvents = regSession(0, "test.exe")
			log := regLog(1)
			v := &log.Events[0]
			v.OwnPCA = true
			v.Store = "PCA"
			switch variant {
			case "different path":
				v.OwnPCA = false
			case "not PCA":
				v.Store = "BAM"
			case "missing hash":
				s.targetEvents[1].Hash = ""
			case "late":
				v.When = regTime(2100)
			case "wrong actor":
				v.Guid = "other"
			case "no game":
				s.targetEvents = nil
			}
			s.acceptRegEvents(log)
			s.investigations()
			s.r.finish(false)
			if (s.r.Status == yellow) != (variant == "own") || s.r.Status == red || s.r.Registry.Bursts != 0 {
				t.Fatal(s.r)
			}
		})
	}
}
