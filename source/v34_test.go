package main

import (
	"encoding/json"
	"nova/source/internal/catalog"
	"strings"
	"testing"
	"time"
)

func Test34Coverage(t *testing.T) {
	for _, state := range []string{checked, empty, notApplicable, unavailable, partial, "1102", "104"} {
		s := automaticSample()
		s.source("base", "", true)
		switch state {
		case "1102":
			s.clears([]Event{{ID: 1102, Record: 1, When: now()}})
		case "104":
			s.clears([]Event{{ID: 104, Record: 1, When: now(), Channel: "System"}})
		default:
			s.availability("fixture", "denied or empty", state)
		}
		s.r.finish(false)
		want := state == checked || state == empty || state == notApplicable
		if (s.r.Status == green) != want || s.r.Limited == want || len(s.r.Summary) < 5 || len(s.r.Summary) > 10 {
			t.Fatal(state, s.r)
		}
	}
}
func Test34Lifecycle(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	at := func(n int) time.Time { return start.Add(time.Duration(n) * time.Second) }
	for _, variant := range []string{"linked", "same", "CCleaner", "overlay", "update", "copy", "ambiguous", "partial", "clock", "duplicate"} {
		t.Run(variant, func(t *testing.T) {
			s := automaticSample()
			s.req.Journal = true
			x := Event{ID: 1, Record: 1, When: stamp(at(1)), Guid: "A", Image: `C:\Users\private\x.exe`, Hash: h}
			g := Event{ID: 1, Record: 2, When: stamp(at(2)), Guid: "B", Image: "GTA5.exe"}
			a := Event{ID: 8, Record: 3, When: stamp(at(3)), Guid: "A", Image: x.Image, Target: g.Image, TargetGuid: "B"}
			d := Event{ID: 26, Record: 4, When: stamp(at(6)), Guid: "C", Image: "helper.exe", File: `C:\Users\private\y.exe`, Hash: h}
			seq := []change{{1, 7, usnCreate, "x.exe", at(0)}, {2, 7, usnOld, "x.exe", at(4)}, {3, 7, usnNew, "y.exe", at(5)}, {4, 7, usnDelete, "y.exe", at(6)}}
			switch variant {
			case "same":
				d.Guid = x.Guid
			case "CCleaner":
				d.Image = "CCleaner64.exe"
			case "overlay":
				s.rules.Trusted = map[string]catalog.Entry{h: {}}
			case "update":
				a.ID = 10
			case "copy":
				d.Hash = gameHash
			case "ambiguous":
				seq[2].reason |= usnOld
			case "partial":
				seq = seq[1:]
			case "clock":
				seq[3].at = at(2)
			case "duplicate":
				seq = append(seq, seq...)
			}
			s.lifetimes(seq, time.Now())
			s.targetEvents = []Event{x, g, a, d}
			s.investigations()
			found := false
			for _, e := range s.r.Evidence {
				if e.Tag == "cleanup" && e.Source == "USN + Sysmon 1, 8, 23/26" && e.Kind == "review" {
					found = true
				}
				if e.Alternative == "" || strings.Contains(e.Fact, "private") || e.Kind == "confirmed" {
					t.Fatal(e)
				}
			}
			if found != (variant == "linked") {
				t.Fatal(variant, s.r.Evidence)
			}
		})
	}
}
func Test34Burst(t *testing.T) {
	s := automaticSample()
	var rows []change
	for i := 1; i <= 12; i++ {
		rows = append(rows, change{0, uint64(i), usnDelete, "update.dll", time.Now().Add(-time.Minute)})
	}
	s.lifetimes(rows, time.Now())
	if len(s.r.Evidence) != 1 || s.r.Evidence[0].Kind != "info" {
		t.Fatal(s.r)
	}
}
func Test34JournalContinuity(t *testing.T) {
	for _, m := range []journalMark{{1, 2, 60}, {1, 3, 60}, {2, 3, 60}, {1, 2, 40}} {
		s := automaticSample()
		s.priorUSN = &journalMark{1, 2, 50}
		s.checkJournal(m, 1)
		if s.r.Limited != (m.volume == 1 && (m.id != 2 || m.end < 50)) {
			t.Fatal(m)
		}
	}
	s := automaticSample()
	s.journalContinuity(7, 8)
	if !s.r.Limited {
		t.Fatal("reset")
	}
}
func Test34Stores(t *testing.T) {
	s := automaticSample()
	s.pfCoverage(0, false, 72*time.Hour, time.Time{}, time.Time{})
	if len(s.r.Evidence) != 0 {
		t.Fatal("access denied")
	}
	s.pfCoverage(0, true, 72*time.Hour, time.Time{}, time.Time{})
	if !s.r.Limited || len(s.r.Evidence) != 1 {
		t.Fatal("empty")
	}
	t0 := time.Now().Add(-time.Hour)
	path := `C:\Users\private\lab.exe`
	s.starts = []launchRecord{{path: path, source: "BAM", at: t0}}
	s.missingRuns(map[string]time.Time{"lab.exe": t0}, map[string]bool{lowerPath(path): true})
	raw, _ := json.Marshal(s.r)
	if len(s.r.Evidence) != 2 || strings.Contains(string(raw), "private") {
		t.Fatal(string(raw))
	}
	b := make([]byte, 28)
	le.PutUint64(b, 2)
	le.PutUint64(b[16:], uint64(t0.Unix()+11644473600)*10000000)
	w := text16(path + "\x00")
	le.PutUint32(b[24:], uint32(len(w)/2))
	b = append(b, w...)
	if n, _ := recycleMeta(b); n != "lab.exe" {
		t.Fatal(n)
	}
	for i := 0; i < len(b); i++ {
		if n, _ := recycleMeta(b[:i]); n != "" {
			t.Fatal(i)
		}
	}
}
func Test34Hardware(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	id := `PCI\VEN_ABCD&DEV_1234&SUBSYS_12345678&REV_02`
	inst := id + `\PRIVATE`
	header := ">>>  [Device Install (Hardware initiated) - " + inst + "]\r\n"
	line := ">>>  Section start " + now.Add(-time.Hour).Format("2006/01/02 15:04:05.000") + "\r\n"
	log, ok := setupEvents([]byte(header+line), time.Local, now, 1)
	classic := ">>>  " + now.Add(-time.Hour).Format("2006/01/02 15:04:05.000") + ": Section start\r\n"
	if m, ok := setupEvents([]byte(header+classic), time.Local, now, 1); !ok || len(m) != 1 {
		t.Fatal(m)
	}
	if !ok || len(log) != 1 {
		t.Fatal(log)
	}
	if _, ok := setupEvents([]byte(header), time.Local, now, 1); ok {
		t.Fatal("truncated")
	}
	for _, variant := range []string{"linked", "no tool", "Vivado", "Windows Update", "NIC", "absent", "partial", "untrusted", "stale", "denied"} {
		s := sample()
		p := pciSnapshot{AdapterRead: true, Adapters: []string{inst}, Instances: []string{inst}, List: []Device{{Class: "Net", ID: id, Compatible: `PCI\CC_0200`, Service: "fixture"}}}
		tool := launchRecord{path: "pcileech.exe", at: now.Add(-time.Hour)}
		m := map[string]catalog.DeviceProfile{"ABCD:1234:12345678": {Class: "02", Revisions: []string{"01"}, Reference: "fixture"}}
		s.rules.DeviceProfiles = m
		switch variant {
		case "no tool":
			tool = launchRecord{}
		case "Vivado":
			tool.path = "vivado.exe"
		case "Windows Update":
			p.List[0].Problem = "28"
			s.rules.DeviceProfiles = nil
		case "NIC":
			s.rules.DeviceProfiles = nil
		case "absent":
			p.Instances = []string{"other"}
		case "partial":
			p.List[0].Partial = true
		case "untrusted":
			s.r.Publisher = ""
		case "stale":
			tool.at = now
		case "denied":
			p.AdapterRead = false
			s.rules.DeviceProfiles = nil
		}
		s.hardwareContext(p, log, []launchRecord{tool})
		s.r.finish(false)
		raw, _ := json.Marshal(s.r)
		if (s.r.Status == yellow) != (variant == "linked") || s.r.Status == red || strings.Contains(string(raw), "PRIVATE") || variant == "NIC" && len(s.r.Evidence) > 0 {
			t.Fatal(variant, s.r)
		}
	}
}
func Test34Profiles(t *testing.T) {
	r := catalog.Rules{Version: 2, Expires: stamp(time.Now().Add(time.Hour)), Domains: []string{"example.org"}, DeviceProfiles: map[string]catalog.DeviceProfile{"ABCD:1234:12345678": {Class: "02", Revisions: []string{"01"}, Reference: "fixture"}}}
	if catalog.Validate(r, 1, time.Now()) != nil {
		t.Fatal("profile")
	}
	r.DeviceProfiles["*"] = catalog.DeviceProfile{}
	if catalog.Validate(r, 1, time.Now()) == nil {
		t.Fatal("wildcard")
	}
}
func Test34PFShortLayout(t *testing.T) {
	b := make([]byte, 296)
	copy(b[4:], "SCCA")
	copy(b[16:], text16("LAB.EXE"))
	le.PutUint32(b[12:], 296)
	le.PutUint32(b[84:], 296)
	le.PutUint32(b[200:], 7)
	for _, v := range []uint32{30, 31} {
		le.PutUint32(b, v)
		if _, n, _ := prefetchInfo(b); n != 7 {
			t.Fatal(v)
		}
	}
	le.PutUint32(b[84:], 304)
	if n, _, _ := prefetchInfo(b); n != "" {
		t.Fatal("truncated")
	}
}
func Test34Privacy(t *testing.T) {
	raw := "{11111111-2222-3333-4444-555555555555}"
	r := Report{ID: "test", Session: &Session{GUID: raw}, Evidence: []Evidence{{Fact: raw + " · " + `C:\Users\private\file.exe`}}, Devices: []Device{{Provider: `D:\private\bin`}}}
	r.hideIdentifiers()
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), "private") || strings.Contains(string(b), raw) || !strings.Contains(r.Evidence[0].Fact, r.Session.GUID) || strings.Contains(string(b), "\"Tag\"") {
		t.Fatal(string(b))
	}
}
func Test34MalformedJournal(t *testing.T) {
	b := make([]byte, 80)
	le.PutUint32(b, 80)
	le.PutUint16(b[4:], 2)
	le.PutUint16(b[56:], 10)
	le.PutUint16(b[58:], 61)
	if _, ok := journalRecords(b, nil); ok {
		t.Fatal("unaligned")
	}
	le.PutUint16(b[58:], 60)
	le.PutUint16(b[4:], 3)
	if _, ok := journalRecords(b, nil); ok {
		t.Fatal("unsupported")
	}
}
func Test34Limits(t *testing.T) {
	s := automaticSample()
	var seq []change
	at := time.Now().Add(-time.Minute)
	for i := uint64(1); i <= 129; i++ {
		seq = append(seq, change{1, i, usnCreate, "a.exe", at}, change{2, i, usnOld, "a.exe", at}, change{3, i, usnNew, "b.exe", at}, change{4, i, usnDelete, "b.exe", at})
	}
	s.lifetimes(seq, time.Now())
	if !s.r.Limited || len(s.cycles) != 128 {
		t.Fatal(len(s.cycles))
	}
}
