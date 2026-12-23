package main

import (
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const sampleExe = `c:\users\confidential\appdata\utility.exe`

func TestRegistryNames(t *testing.T) {
	for _, tc := range []struct{ store, key, want string }{
		{"UserAssist", rot13(sampleExe), sampleExe},
		{"PCA", strings.ToUpper(sampleExe), sampleExe},
		{"MUICache", sampleExe + ".FriendlyAppName", sampleExe},
		{"MUICache", sampleExe + ".ApplicationCompany", ""},
		{"PCA", `c:\temp\..\utility.exe`, ""},
		{"PCA", `\\share\utility.exe`, ""},
		{"UserAssist", rot13("utility.exe"), ""},
		{"BAM", sampleExe, ""},
		{"PCA", sampleExe + ":a.exe", ""},
		{"PCA", sampleExe + "\u202e.exe", ""},
	} {
		if got := registryProgram(tc.store, tc.key); got != tc.want {
			t.Fatalf("%q -> %q", tc.key, got)
		}
	}
}
func TestRegistryComposition(t *testing.T) {
	for _, mode := range []string{"replacement", "partial", "clock", "empty", "unchanged", "dma", "two-stores"} {
		t.Run(mode, func(t *testing.T) {
			s := localSample()
			if mode == "dma" {
				s.req.Mode = mode
			}
			s.beginRegistry(RegistryFrame{})
			t0 := time.Now().UTC().Add(-time.Hour)
			a := regIndex{t0, t0.Add(time.Second), map[string]pathSet{"PCA": {sampleExe: true}}}
			b := regIndex{t0.Add(time.Minute), t0.Add(2 * time.Minute), map[string]pathSet{"PCA": {`c:\temp\other.exe`: true}}}
			switch mode {
			case "partial":
				b.Paths["PCA"] = nil
			case "clock":
				b.From = a.From
			case "empty":
				b.Paths["PCA"] = pathSet{}
			case "unchanged":
				b.Paths = a.Paths
			case "two-stores":
				a.Paths["UserAssist"] = a.Paths["PCA"]
				b.Paths["UserAssist"] = b.Paths["PCA"]
			}
			s.compareIndex(a, b)
			s.linkEntryLoss(nil)
			if mode == "dma" {
				if s.r.Registry != nil {
					t.Fatal("DMA")
				}
				return
			}
			if mode == "partial" || mode == "clock" {
				if len(s.lost) != 0 || len(s.r.Registry.Changes) != 0 || s.r.Sources[0].OK {
					t.Fatal("failed open")
				}
				return
			}
			d := s.r.Registry.Changes[0]
			if mode == "replacement" && (d.Added != 1 || d.Missing != 1 || d.Before != d.After) {
				t.Fatal(d)
			}
			if mode == "unchanged" && (d.Added != 0 || d.Missing != 0) {
				t.Fatal(d)
			}
			if mode == "empty" && (d.Missing != 1 || d.After != 0) {
				t.Fatal(d)
			}
			if mode == "two-stores" {
				if len(s.r.Evidence) != 1 || s.r.Evidence[0].Kind != "info" {
					t.Fatal(s.r.Evidence)
				}
			} else if len(s.r.Evidence) != 0 {
				t.Fatal("isolated change")
			}
		})
	}
}

func regFixture(mode string) *Scan {
	s := localSample()
	base := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	at := func(n int) string { return stamp(base.Add(time.Duration(n) * time.Second)) }
	p := sampleExe
	if mode == "cleaner" {
		p = `c:\users\confidential\appdata\ccleaner.exe`
	}
	g := Event{ID: 1, Record: 1, Guid: "game", Image: labGame, When: at(0)}
	x := Event{ID: 1, Record: 2, Guid: "actor", Image: p, When: at(1), Hash: h}
	v := Event{ID: 8, Record: 3, Guid: x.Guid, Image: p, Target: g.Image, TargetGuid: g.Guid, When: at(2)}
	reg := regRemoval{Record: 4, Store: "MUICache", Action: "DeleteValue", OwnEntry: true, Guid: x.Guid, Image: p, When: at(6)}
	s.r.Start = at(3)
	s.r.Runs = []GameRun{{Record: 1, Start: g.When, Game: basename(g.Image)}}
	s.beginRegistry(RegistryFrame{At: at(3)})
	switch mode {
	case "foreign":
		x.OtherUser = true
	case "trusted":
		x.Hash = gameHash
	case "wrong-path":
		reg.Image = `c:\users\other\appdata\utility.exe`
	case "wrong-guid":
		reg.Guid = "other"
	case "wrong-order":
		reg.Record = 2
	case "handle":
		v.ID = 10
	case "cut":
		s.regTraceCut = true
	case "unknown":
		reg.Guid = "-"
	case "bad-flag":
		reg.Store = "BAM"
	case "ua":
		reg.Store = "UserAssist"
	case "blank":
		x.Hash = ""
	case "blocked":
		s.omitPartial("bin")
	case "ambiguous":
		s.retain(p, "audit", "Security", base.Add(8*time.Second))
	case "late":
		reg.When = at(900)
	case "old":
		reg.When = at(0)
	case "before":
		s.retain(p, "bin", "Корзина", base.Add(5*time.Second))
	}
	s.targetEvents = []Event{g, x, v}
	if mode == "duplicate" {
		s.targetEvents = append(s.targetEvents, x)
	}
	if mode == "snapshot" {
		a := regIndex{base.Add(4 * time.Second), base.Add(5 * time.Second), map[string]pathSet{"PCA": {p: true}}}
		b := regIndex{base.Add(10 * time.Second), base.Add(11 * time.Second), map[string]pathSet{"PCA": {}}}
		s.compareIndex(a, b)
	} else {
		s.acceptRegEvents(registryLog{Events: []regRemoval{reg}, Read: 1, Cut: mode == "partial"})
	}
	if mode != "no-file" && mode != "before" {
		kind := "bin"
		if mode == "audit" {
			kind = "audit"
		}
		when := base.Add(8 * time.Second)
		if mode == "late" {
			when = base.Add(901 * time.Second)
		}
		s.retain(p, kind, "Удаление файла", when)
	}
	s.linkEntryLoss([]gameContact{{Start: x, Action: v, Game: g}})
	s.finalizeSentinel(mode == "cancel")
	return s
}

func TestRegistryProof(t *testing.T) {
	for _, mode := range []string{"mui", "ua", "audit", "snapshot", "no-file", "foreign", "handle", "duplicate", "trusted", "wrong-path", "wrong-guid", "wrong-order", "cut", "partial", "unknown", "bad-flag", "blank", "blocked", "ambiguous", "late", "old", "before", "cancel", "cleaner"} {
		t.Run(mode, func(t *testing.T) {
			s := regFixture(mode)
			want := mode == "mui" || mode == "ua" || mode == "audit" || mode == "snapshot"
			if mode == "no-file" && len(s.r.Evidence) != 1 {
				t.Fatal("missing informational case")
			}
			raw, err := json.Marshal(s.r)
			if err != nil || strings.Contains(strings.ToLower(string(raw)), "confidential") {
				t.Fatal("privacy")
			}
			imported, err := importReport(raw)
			if err != nil {
				t.Fatal(err)
			}
			for _, report := range []Report{s.r, imported} {
				got := false
				for _, e := range report.Evidence {
					if e.Kind == "review" {
						got = true
						if e.Rule != "thread-registry-removal" || !e.Fragile || e.Alternative == "" {
							t.Fatal(e)
						}
					}
				}
				if got != want {
					t.Fatalf("%t %v", want, report.Evidence)
				}
			}
		})
	}
}
func TestRegImport(t *testing.T) {
	for _, test := range []string{"imbalance", "missing", "duplicate", "wrong-run", "partial", "legacy", "wrong-object", "invented-parent"} {
		t.Run(test, func(t *testing.T) {
			r := regFixture("snapshot").r
			switch test {
			case "imbalance":
				r.Registry.Changes[0].Added = -1
			case "duplicate":
				r.Registry.Changes = append(r.Registry.Changes, r.Registry.Changes[0])
			case "wrong-run":
				r.Runs = nil
			case "missing":
				r.Registry = nil
			case "legacy":
				r.Registry.Changes = nil
				asLegacy(&r, stableBuild)
			case "partial":
				r = regFixture("mui").r
				r.Registry.LogPartial = true
			case "wrong-object":
				r.Evidence[0].Facts[2].Object = "other.exe"
			case "invented-parent":
				r.Evidence[0].Facts[1].Parents = []string{"unknown"}
			}
			b, _ := json.Marshal(r)
			v, err := importReport(b)
			reject := test == "imbalance" || test == "duplicate"
			if (err != nil) != reject || !reject && v.Evidence[0].Kind != "info" {
				t.Fatal(test, err)
			}
		})
	}
}

func TestAssistHistoricalJoin(t *testing.T) {
	for _, mode := range []string{"direct", "alias", "unmapped", "parent", "unc", "partial", "no-session", "no-delete", "cleaner", "collision", "old", "overlap", "ambiguous", "security", "truncated", "other-session", "cut", "late", "missing-time", "unknown-layout"} {
		t.Run(mode, func(t *testing.T) {
			s := localSample()
			base := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
			path := sampleExe
			folder := map[string]string{"{lab}": `C:\Users\confidential\AppData`}
			item := regItem{Source: "UserAssist", When: base, Name: `{LAB}\utility.exe`, AssistLayout: true}
			s.windows = []gameWindow{{"GTA5.exe", stamp(base.Add(-time.Minute)), stamp(base.Add(time.Minute)), 1, 9}}
			switch mode {
			case "direct":
				item.Name = ""
				item.Path = path
			case "unmapped":
				folder = nil
			case "unc":
				folder["{lab}"] = `\\host\share\appdata`
			case "parent":
				item.Name = `{lab}\sub\..\utility.exe`
			case "no-session":
				s.windows = nil
			case "cleaner":
				path = `c:\users\confidential\appdata\ccleaner.exe`
				item.Name = `{lab}\ccleaner.exe`
			case "collision":
				path = `c:\users\another\appdata\utility.exe`
			case "old":
				item.When = base.Add(-8 * 24 * time.Hour)
			case "overlap":
				s.windows = append(s.windows, s.windows[0])
			case "ambiguous":
				s.retain(path, "audit", "Security", base.Add(time.Second))
			case "security":
				s.starts = append(s.starts, launchRecord{path: path, source: "Security 4688", at: base})
			case "truncated":
				s.omitPartial("bin")
			case "other-session":
				item.When = base.Add(-2 * time.Minute)
			case "cut":
				s.trails.cut = true
			case "late":
				item.When = base.Add(45 * time.Second)
			case "missing-time":
				item.When = time.Time{}
			case "unknown-layout":
				item.AssistLayout = false
			}
			s.indexAssist([]regItem{item}, folder, mode != "partial")
			if mode != "no-delete" {
				s.retain(path, "bin", "Корзина", base.Add(15*time.Second))
			}
			s.localLinks()
			want := mode == "alias" || mode == "direct" || mode == "security"
			if want != (len(s.r.Evidence) == 1) {
				t.Fatalf("unexpected %v", s.r.Evidence)
			}
			for _, e := range s.r.Evidence {
				if e.Kind != "info" || e.Rule != "activity-residue" || e.Facts[0].Attribution != "account" || (mode == "security") != (e.Facts[0].Class == "security") {
					t.Fatal(e)
				}
			}
			b, _ := json.Marshal(s.r)
			if strings.Contains(strings.ToLower(string(b)), "confidential") {
				t.Fatal("private path")
			}
		})
	}
}

func TestAssistLayout(t *testing.T) {
	b := make([]byte, 80)
	at := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	binary.LittleEndian.PutUint32(b[4:], 17)
	binary.LittleEndian.PutUint64(b[60:], uint64(at.Unix()+11644473600)*10000000)
	for i := 0; i <= len(b); i++ {
		var item regItem
		item.assistData(b[:i])
		if item.AssistLayout != (i == 72) || i == 72 && (!item.When.Equal(at) || item.Count != 17) {
			t.Fatalf("size %d: %+v", i, item)
		}
	}
}

func TestBinVolumeCommit(t *testing.T) {
	s := localSample()
	at := time.Now().UTC().Add(-time.Minute)
	rows := []binObservation{{sampleExe, at}}
	s.acceptBinVolume(rows, false)
	if len(s.trails.byPath[sampleExe]) > 0 {
		t.Fatal("partial listing used")
	}
	s.acceptBinVolume(rows, true)
	s.acceptBinVolume([]binObservation{{`d:\users\confidential\appdata\utility.exe`, at}}, false)
	if len(s.trails.byPath) != 1 || len(s.trails.byPath[sampleExe]) != 1 {
		t.Fatal("volumes must stay independent")
	}
}

func TestRegistryImportConsistency(t *testing.T) {
	for _, test := range []string{"before-scan", "after-scan", "inconsistent-frame", "forged-store", "wrong-event", "reordered", "legacy-patch", "previous-patch", "future-time"} {
		t.Run(test, func(t *testing.T) {
			r := regFixture("snapshot").r
			d := &r.Registry.Changes[0]
			switch test {
			case "before-scan":
				d.From = stamp(parseTime(r.Start).Add(-time.Minute))
			case "after-scan":
				d.To = stamp(parseTime(r.End).Add(2 * time.Second))
			case "inconsistent-frame":
				v := *d
				v.Store = "MUICache"
				v.From = stamp(parseTime(v.From).Add(time.Second))
				r.Registry.Changes = append(r.Registry.Changes, v)
			case "forged-store":
				r.Evidence[0].Facts[1].Source += "123"
			case "wrong-event":
				r.Evidence[0].Facts[0].Source = "Sysmon 10 · №3"
			case "reordered":
				r = regFixture("mui").r
				r.Evidence[0].Facts[1].Source = "Sysmon 12 · MUICache №2"
			case "previous-patch":
				asLegacy(&r, "1.1.1")
			case "legacy-patch":
				asLegacy(&r, registryBuild)
			case "future-time":
				r.Evidence[0].Facts[2].Start = stamp(time.Now().Add(time.Hour))
			}
			b, _ := json.Marshal(r)
			v, err := importReport(b)
			if test == "before-scan" || test == "after-scan" || test == "inconsistent-frame" {
				if err == nil {
					t.Fatal("mismatched interval")
				}
				return
			}
			if err != nil || len(v.Evidence) != 1 || (v.Evidence[0].Kind == "review") != (test == "legacy-patch" || test == "previous-patch") {
				t.Fatal("unexpected result", test, err)
			}
		})
	}
}
func TestAssistPrecedence(t *testing.T) {
	for _, test := range []string{"stale", "near"} {
		s := localSample()
		at := time.Now().Add(-time.Hour)
		s.assist = []launchRecord{{path: sampleExe, source: "UserAssist", at: at}}
		s.retain(sampleExe, "bin", "bin", at.Add(time.Minute))
		when := at
		if test == "stale" {
			when = at.Add(-time.Hour)
		}
		s.retain(sampleExe, "launch", "Security 4688", when)
		s.addAssistHistory()
		_, ok := only(s.trails.byPath[sampleExe], "assist", time.Time{}, time.Now())
		if ok != (test == "stale") {
			t.Fatal(test)
		}
	}
}
