package main

import (
	"database/sql"
	"encoding/json"
	"nova/source/internal/catalog"
	"strings"
	"testing"
	"time"
)

func game31() *Scan {
	s := sample()
	s.rules = catalog.Builtin
	s.req = Request{Mode: "game", Consent: true, Days: 7, Deep: true}
	s.source("Контроль", "", true)
	return s
}

func Test31OnlyTwoModes(t *testing.T) {
	for _, q := range []Request{
		{Mode: "web", Days: 7, Consent: true},
		{Mode: "dma", Days: 7, Consent: true, BrowserHistory: true},
		{Mode: "dma", Days: 7, Consent: true, Cross: true},
		{Mode: "game", Days: 7, Consent: true, MailConsent: true, Email: "a@example.com"},
	} {
		if new(App).start(q) == nil {
			t.Fatalf("invalid request %+v", q)
		}
	}
}

func Test31Names(t *testing.T) {
	for _, tc := range []struct {
		name            string
		found, specific bool
	}{
		{"VANISH_Rage-MP.exe", true, true}, {"Leet (1337).zip", true, true}, {"1337 Cheats.dll", true, true}, {"Ваниш RAGE MP.exe", true, true},
		{"Vanish.Trigger.exe", true, true}, {"RET9 Majestic.exe", true, true}, {"0x-Cheats.exe", true, true},
		{"Vanish.exe", true, false}, {"1337.dll", true, false}, {"photo1337.exe", false, false}, {"vanishing.exe", false, false},
		{"Ваниш.pdf", false, false}, {"fleet.exe", false, false}, {`C:\Vanish_RageMP\notes.exe`, false, false},
	} {
		s := game31()
		label, ok := s.product(tc.name)
		if (label != "") != tc.found || ok != tc.specific {
			t.Errorf("%v label=%s specific=%t", tc, label, ok)
		}
		s.nameSignal(tc.name, "", h, "", "fixture")
		s.r.finish(false)
		if s.r.Status != green {
			t.Fatal(tc, s.r)
		}
	}
	s := game31()
	s.req.Mode = "dma"
	if name, _ := s.product("leet1337.exe"); name != "" {
		t.Fatal(name)
	}
	s.req.Mode = "game"
	s.rules = catalog.Rules{Version: 2, Keywords: map[string]catalog.Entry{"fixture": {Name: "custom"}}}
	if name, _ := s.product("leet1337.exe"); name != "" {
		t.Fatal("custom rules expanded", name)
	}
}
func Test31Removal(t *testing.T) {
	start := time.Now().Add(-4 * time.Hour)
	at := func(n int) string { return stamp(start.Add(time.Duration(n) * time.Minute)) }
	for _, test := range []string{"self", "thread", "updater", "trusted", "copy", "bad hash", "order", "late", "different game", "other user", "read only", "metadata", "short", "post-exit", "expired post-exit", "reused name"} {
		t.Run(test, func(t *testing.T) {
			s := game31()
			path := `C:\secret\unknown.exe`
			game := Event{ID: 1, Record: 1, Image: "GTA5.exe", Guid: "g", When: at(0)}
			exe := Event{ID: 1, Record: 2, Image: path, Hash: h, Guid: "x", When: at(1)}
			contact := Event{ID: 10, Record: 3, Guid: "x", Image: path, Access: "0x28", Target: game.Image, TargetGuid: "g", When: at(2)}
			del := Event{ID: 26, Record: 5, Guid: "x", Image: path, File: path, Hash: h, When: at(4)}
			var more []Event
			want := green
			switch test {
			case "self":
				want = yellow
			case "thread":
				contact.ID = 8
				del.Image = "cleanup.exe"
				del.Guid = "z"
				want = yellow
			case "updater":
				del.Image = "updater.exe"
				del.Guid = "z"
			case "trusted":
				s.rules.Trusted = map[string]catalog.Entry{h: {Name: "lab"}}
			case "copy":
				del.File = `D:\unknown.exe`
			case "bad hash":
				del.Hash = "invalid"
			case "order":
				del.Record = 3
			case "late":
				del.When = at(63)
			case "different game":
				contact.TargetGuid = "unrelated"
			case "other user":
				exe.OtherUser = true
			case "read only":
				contact.Access = "0x10"
			case "metadata":
				exe.Original = "Vanish.Trigger.exe"
				del.Hash = gameHash
				want = yellow
			case "short":
				exe.Original = "1337.exe"
				del.Hash = gameHash
			case "post-exit", "expired post-exit":
				more = append(more, Event{ID: 5, Record: 4, Image: game.Image, Guid: "g", When: at(3)})
				if test == "post-exit" {
					want = yellow
				} else {
					del.When = at(34)
				}
			case "reused name":
				del.Hash = gameHash
			}
			s.targetEvents = append(more, del, game, contact, exe)
			s.analyze(Trace{Events: s.targetEvents})
			s.investigations()
			s.r.finish(false)
			b, _ := json.Marshal(s.r)
			if s.r.Status != want || strings.Contains(string(b), "secret") {
				t.Fatal(string(b))
			}
			if test == "self" && !strings.Contains(string(b), "удалил собственный") {
				t.Fatal(string(b))
			}
			if test == "post-exit" && s.r.Runs[0].After != 1 {
				t.Fatal(s.r)
			}
		})
	}
}

func Test31DeleteIndex(t *testing.T) {
	prior := Event{ID: 7, Record: 50, When: now(), Hash: h, Module: `C:\lab.dll`}
	list := []Event{}
	for _, rec := range []int64{99, 70, 2, 60, 55, 43} {
		v := Event{ID: 23, Record: rec, When: prior.When, File: "c:/lab.dll", Hash: h}
		if rec == 55 {
			v.File = "d:/lab.dll"
		}
		list = append(list, v)
	}
	got, ok := indexDeletes(list).next(prior.Module, h, prior, time.Hour)
	if !ok || got.Record != 60 {
		t.Fatal(got)
	}
}

func Test31ConcurrentBrowserOptions(t *testing.T) {
	p := t.TempDir() + "/History"
	fixture(t, p, false)
	db, e := sql.Open("sqlite3", p)
	if e != nil {
		t.Fatal(e)
	}
	for _, q := range []string{"ALTER TABLE downloads ADD COLUMN state INTEGER DEFAULT 1", "ALTER TABLE downloads ADD COLUMN end_time INTEGER", "ALTER TABLE downloads ADD COLUMN target_path TEXT", "ALTER TABLE downloads ADD COLUMN hash BLOB", `UPDATE downloads SET end_time=start_time,hash=x'` + h + `',target_path='C:\hidden\Leet (1337).zip'`} {
		if _, e = db.Exec(q); e != nil {
			t.Fatal(e)
		}
	}
	db.Close()
	for _, tc := range []struct {
		cross, history bool
		count, hashes  int
	}{{true, false, 0, 1}, {false, true, 3, 0}, {true, true, 3, 1}} {
		s := game31()
		s.req.Cross = tc.cross
		s.req.BrowserHistory = tc.history
		s.history(p, "Chrome", false, 7)
		b, _ := json.Marshal(s.r)
		if len(s.r.Evidence) != tc.count || len(s.downloads) != tc.hashes || strings.Contains(string(b), "hidden") || strings.Contains(string(b), "private") || strings.Contains(string(b), ".zip") {
			t.Fatal(tc, string(b))
		}
	}
}
func Test31CIMNotComplete(t *testing.T) {
	s := sample()
	d := Device{ID: `PCI\VEN_10EE&DEV_9999`, Class: "NET", Compatible: `PCI\CC_0400`, Partial: true}
	s.hardware([]Device{d})
	s.r.finish(false)
	if s.r.Complete || s.r.Status != "" {
		t.Fatal(s.r)
	}
}
func Test31BeforeStart(t *testing.T) {
	for _, variant := range []string{"same", "copy", "other", "old", "disabled"} {
		s := game31()
		t0 := time.Now().Add(-time.Hour)
		a := Event{ID: 1, Record: 1, Image: "test.exe", Guid: "x", Hash: h, When: stamp(t0)}
		d := Event{ID: 23, Record: 2, Image: a.Image, Guid: "x", Hash: h, File: a.Image, When: stamp(t0.Add(time.Minute))}
		g := Event{ID: 1, Record: 3, Guid: "y", Image: "GTA5.exe", When: stamp(t0.Add(2 * time.Minute))}
		switch variant {
		case "copy":
			d.File = "copy.exe"
		case "other":
			d.Guid = "z"
		case "old":
			g.When = stamp(t0.Add(31 * time.Minute))
		case "disabled":
			s.req.Deep = false
		}
		s.targetEvents = []Event{d, g, a}
		s.investigations()
		s.r.finish(false)
		if (len(s.r.Evidence) == 1) != (variant == "same") || s.r.Status != green {
			t.Fatal(variant, s.r)
		}
	}
}
func Test31NoConfirmationAfterExit(t *testing.T) {
	s := sample()
	g := Event{ID: 1, Record: 11, Guid: "g", Image: "C:/GTA5.exe", Hash: gameHash, When: now()}
	exit := g
	exit.ID = 5
	exit.Record = 12
	load := g
	load.ID = 7
	load.Record = 13
	load.Module = "lab.dll"
	load.Hash = h
	s.analyze(Trace{Events: []Event{load, exit, g}})
	s.r.finish(false)
	if s.r.Status != yellow {
		t.Fatal(s.r)
	}
}

func Test31Slots(t *testing.T) {
	a := Device{Name: "A", ID: "test", Compatible: "class", Location: "PCI-A"}
	b := a
	b.Location = "PCI-B"
	for _, tc := range []string{"same", "partial", "new", "different board"} {
		s := game31()
		s.previousBoard = "board"
		s.r.Board = "board"
		s.previous = []Device{a}
		s.r.Devices = []Device{b}
		switch tc {
		case "partial":
			s.r.Devices[0].Partial = true
		case "different board":
			s.r.Board = "other"
		case "same":
			s.r.Devices[0].Location = "pci-a"
		}
		s.compareSlots()
		s.r.finish(false)
		if (len(s.r.Evidence) == 2) != (tc == "new") || s.r.Status != green {
			t.Fatal(tc, s.r)
		}
	}
}
