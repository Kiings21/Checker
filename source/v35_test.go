package main

import (
	"encoding/json"
	"nova/source/internal/catalog"
	"strings"
	"testing"
	"time"
)

func Test35Explanation(t *testing.T) {
	for _, key := range []string{"full", "optional", "required", "cancel", "review", "cleared"} {
		s := automaticSample()
		s.source("base", "", true)
		s.dependent("prior", "", false)
		if key == "optional" || key == "required" || key == "review" {
			s.availability("Security", "закрыт", unavailable)
		}
		if key == "required" {
			s.source("История игры", "нет Sysmon", false)
		}
		if key == "cleared" {
			s.clears([]Event{{ID: 1102, Record: 45, When: now()}})
		}
		if key == "review" {
			s.add(Evidence{Title: "test", Kind: "review"})
		}
		s.r.finish(key == "cancel")
		r := s.r
		if r.Outcome == "" || len(r.Summary) > 10 || r.Summary[1] != r.Outcome || r.Limited != (key != "full") || (r.Status == green) != (key == "full") || (r.Status == yellow) != (key == "review") {
			t.Fatal(key, r)
		}
		if key != "full" && len(r.Constraints) == 0 {
			t.Fatal(key)
		}
		if key == "required" && (!r.Constraints[0].Required || r.Constraints[0].Action == "" || !strings.Contains(r.Outcome, "Недостаточно")) {
			t.Fatal(r)
		}
		if key == "optional" && (!r.Complete || r.Status != "" || !strings.Contains(r.Outcome, "проверенных данных")) {
			t.Fatal(r)
		}
	}
}
func Test35ArchiveInLiveGame(t *testing.T) {
	for _, key := range []string{"same", "disabled", "partial", "pid", "changed", "trusted", "signed", "ordinary", "system", "clock", "one"} {
		s := automaticSample()
		s.req.Archives = key != "disabled"
		path := `c:\users\private\appdata\lab.dll`
		if key == "system" {
			path = `c:\windows\system32\lab.dll`
		}
		f := Traits{Input: true, Game: true, Visual: true}
		if key == "ordinary" {
			f = Traits{Input: true}
		}
		s.archiveItems = []archiveItem{{"test", EntryInfo{"lab.dll", h, gameHash, f}}}
		m := Module{Name: "lab.dll", Hash: h, Code: gameHash, Last: now(), Samples: 2}
		if key == "signed" {
			m.Signature = "Valid"
		}
		if key == "one" {
			m.Samples = 1
		}
		if key == "trusted" {
			s.rules.Trusted = map[string]catalog.Entry{h: {}}
		}
		s.r.Modules = []Module{m}
		a := time.Now().Add(-time.Minute)
		s.compareFrames("1", stamp(a), map[string]string{path: h}, true)
		id, next := "1", h
		if key == "pid" {
			id = "2"
		}
		if key == "changed" {
			next = gameHash
		}
		if key == "clock" {
			a = a.Add(-time.Hour)
		}
		s.compareFrames(id, stamp(a.Add(time.Second)), map[string]string{path: next}, key != "partial")
		s.archiveLinks(nil)
		if (len(s.r.Evidence) > 0) != (key == "same") {
			t.Fatal(key, s.r.Evidence)
		}
		for _, v := range s.r.Evidence {
			if v.Kind != "review" || v.Alternative == "" || strings.Contains(v.Fact, "private") {
				t.Fatal(v)
			}
		}
	}
}
func Test35IndependentRemoval(t *testing.T) {
	t0 := time.Now().Add(-time.Hour)
	at := func(n int) string { return stamp(t0.Add(time.Duration(n) * time.Second)) }
	for _, key := range []string{"ok", "trusted", "off", "access", "other", "stale", "name", "copy", "same", "duplicate", "noHelper", "future", "noRegistry", "cleaner", "archive", "oldArchive"} {
		t.Run(key, func(t *testing.T) {
			s := automaticSample()
			hash := catalog.Digest([]byte("inert demo"))
			helperHash := catalog.Digest([]byte("inert helper"))
			const folder = `C:\Users\private\Downloads\`
			x := Event{ID: 1, Record: 1, Guid: "A", Image: folder + "test.exe", Hash: hash, When: at(0)}
			g := Event{ID: 1, Record: 2, Guid: "G", Image: "GTA5.exe", When: at(1)}
			a := Event{ID: 8, Record: 3, Guid: "A", Image: x.Image, Target: g.Image, TargetGuid: "G", When: at(4)}
			helper := Event{ID: 1, Record: 4, Image: folder + "helper.exe", Guid: "B", When: at(6), Hash: helperHash}
			d := Event{ID: 26, Record: 5, Guid: "B", File: folder + "gone.exe", Image: helper.Image, Hash: hash, When: at(10)}
			s.missing = map[string]bool{lowerPath(x.Image): true}
			s.starts = []launchRecord{{path: x.Image, source: "UserAssist", at: t0}}
			switch key {
			case "off":
				s.req.Deep = false
			case "trusted":
				s.rules.Trusted = map[string]catalog.Entry{hash: {}}
			case "access":
				s.missing = nil
			case "other":
				helper.OtherUser = true
			case "stale":
				s.starts[0].at = t0.Add(-time.Hour)
			case "name":
				d.Hash = h
			case "copy":
				d.File = `C:\Users\private\Temp\gone.exe`
			case "same":
				d.Guid = x.Guid
			case "noHelper":
				helper.Record = 0
			case "future":
				d.When = at(7200)
			case "noRegistry":
				s.starts = nil
			case "cleaner":
				helper.Image = folder + "CCleaner.exe"
				d.Image = helper.Image
			case "archive", "oldArchive":
				s.req.Archives = true
				s.missing = nil
				s.archiveItems = []archiveItem{{"test", EntryInfo{"lab.exe", hash, h, Traits{Game: true, Input: true, Repeat: true}}}}
				if key == "oldArchive" {
					a.When = at(700)
				}
			}
			s.targetEvents = []Event{x, g, a, helper, d}
			if key == "duplicate" {
				d.Record++
				s.targetEvents = append(s.targetEvents, d)
			}
			s.investigations()
			count := 0
			for _, v := range s.r.Evidence {
				if strings.HasPrefix(v.Title, "После обращения к игре удалён") || strings.Contains(v.Title, "программа из архива") {
					if v.Kind != "review" || v.Alternative == "" {
						t.Fatal(v)
					}
					count++
				}
			}
			raw, _ := json.Marshal(s.r)
			if strings.Contains(string(raw), "private") || (count == 1) != (key == "ok" || key == "archive") || count > 1 {
				t.Fatal(key, string(raw))
			}
		})
	}
}
