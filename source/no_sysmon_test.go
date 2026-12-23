package main

import (
	"encoding/json"
	"nova/source/internal/catalog"
	"strings"
	"testing"
	"time"
)

const labPath = "C:\\Users\\Private\\AppData\\module.dll"
const labGame = "C:\\Games\\GTA5.exe"

func localSample() *Scan {
	s := sample()
	s.req = Request{Mode: "game", Deep: true, Days: 7, Memory: true}
	s.r = Report{ID: random(8), Start: now(), Mode: "game"}
	return s
}
func TestLocalCrashBoundaries(t *testing.T) {
	for _, test := range []string{"audit", "recycle", "alert", "both", "ambiguous", "before", "late", "wrong-directory", "trusted", "two-crashes", "cancel", "cut", "missing", "stale", "wronggame", "duplicate", "clock"} {
		t.Run(test, func(t *testing.T) {
			s := localSample()
			at := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
			if test == "stale" {
				at = at.Add(-10 * 24 * time.Hour)
			}
			path := labPath
			app := labGame
			if test == "wronggame" {
				app = "C:\\Games\\other.exe"
			}
			s.correlateCrash(app, at, []string{path})
			if test == "two-crashes" {
				s.correlateCrash(app, at, []string{path})
			}
			if test == "wrong-directory" {
				path = strings.Replace(path, "Private", "other", 1)
			}
			if test == "trusted" {
				s.files = map[string]string{labPath: gameHash}
			}
			d := at.Add(time.Minute)
			if test == "late" {
				d = at.Add(601 * time.Second)
			}
			if test == "before" {
				d = at.Add(-time.Minute)
			}
			if test == "clock" {
				d = time.Now().Add(time.Hour)
			}
			if test == "cut" {
				s.trails.cut = true
			}
			v := Event{ID: 4663, Record: 100, When: stamp(d), File: path, Channel: "0x22", PID: "0x3", Access: "0x70", Image: "cleanup.exe"}
			w := v
			w.Record++
			w.ID = 4660
			switch test {
			case "alert":
			case "recycle":
				s.retain(lowerPath(path), "bin", "Корзина", d)
			case "missing":
				s.auditDeletes([]Event{v})
			case "duplicate":
				s.auditDeletes([]Event{v, w, w})
			default:
				s.auditDeletes([]Event{w, v})
			}
			if test == "ambiguous" {
				s.retain(path, "bin", "Корзина", d)
			}
			if test == "alert" || test == "both" {
				s.defenderLinks([]Event{{ID: 1116, Channel: "GameHack", File: path, When: stamp(at), Record: 21}})
			}
			s.localLinks()
			s.finalizeSentinel(test == "cancel")
			b, err := json.Marshal(s.r)
			if err != nil || strings.Contains(strings.ToLower(string(b)), "private") {
				t.Fatal("privacy", err)
			}
			r, err := importReport(b)
			if err != nil {
				t.Fatal(err)
			}
			count := 0
			for _, e := range r.Evidence {
				if e.Kind == "review" {
					count++
					if e.Rule != "local-crash" || !e.Fragile || e.Alternative == "" || test == "both" && (len(e.Critical) != 1 || e.Critical[0] != "wer") {
						t.Fatal(e)
					}
				}
			}
			want := test == "audit" || test == "recycle" || test == "alert" || test == "both"
			if (count == 1) != want || count > 1 {
				t.Fatal(count, want, r.Evidence)
			}
		})
	}
}
func TestLocalLiveNeedsDistinctObservations(t *testing.T) {
	for _, test := range []string{"valid", "changed", "different", "partial", "clock", "disabled", "mismatch", "general", "ambiguous", "overlays", "multiple", "future", "wrongpid", "single"} {
		s := localSample()
		p := lowerPath(labPath)
		t0 := time.Now().UTC().Add(-30 * time.Minute)
		at := func(n int) string { return stamp(t0.Add(time.Duration(n) * time.Second)) }
		a, b := h, h
		if test == "changed" {
			b = strings.Repeat("c", 64)
		}
		if test == "overlays" {
			s.rules.Trusted = map[string]catalog.Entry{h: {Name: "approved overlay"}}
		}
		if test == "disabled" {
			s.req.Memory = false
		}
		s.compareFrames("1/first", at(0), map[string]string{p: a}, true)
		id := "1/first"
		if test == "wrongpid" {
			id = "1/other"
		}
		if test == "partial" {
			s.compareFrames(id, at(1), nil, false)
		}
		if test == "different" {
			p = strings.Replace(p, "private", "second", 1)
		}
		if test != "single" {
			s.compareFrames(id, at(3), map[string]string{p: b}, true)
		}
		if test == "multiple" {
			s.compareFrames("2", at(3), map[string]string{p: b}, true)
		}
		d := Event{ID: 1116, Record: 22, When: at(5), File: labPath, Channel: "GameHack"}
		if test == "general" {
			d.Channel = "PUA"
		}
		if test == "clock" {
			d.When = at(304)
		}
		if test == "future" {
			d.When = at(2500)
		}
		if test == "mismatch" {
			d.File += ".dll"
		}
		s.defenderLinks([]Event{d})
		if test == "ambiguous" {
			d.Record++
			s.defenderLinks([]Event{d})
		}
		s.localLinks()
		s.finalizeSentinel(false)
		found := false
		for _, v := range s.r.Evidence {
			if v.Kind == "review" {
				found = true
				if v.Rule != "local-live" {
					t.Fatal(test, v)
				}
			}
		}
		if found != (test == "valid") {
			t.Error(test, found)
		}
	}
}
func TestSecurityWindowPair(t *testing.T) {
	now := time.Now().UTC()
	at := func(n int) string { return stamp(now.Add(time.Duration(n) * time.Second)) }
	a := Event{ID: 4688, When: at(-7200), Record: 1, Image: labGame, Channel: "0x9", PID: "0x12"}
	z := a
	z.When = at(-60)
	z.ID = 4689
	z.Record = 4
	for _, test := range []string{"valid", "user", "path", "session", "pid", "reused", "future", "backwards", "duplicate", "missing", "logon", "empty"} {
		b := z
		switch test {
		case "user":
			b.OtherUser = true
		case "path":
			b.Image = "C:\\other\\GTA5.exe"
		case "session":
			b.Channel = "0x1"
		case "pid":
			b.PID = "0x13"
		case "future":
			b.When = at(3)
		case "backwards":
			b.When = at(-10000)
		case "logon":
			b.Channel = ""
		case "empty":
			b.Image = ""
		}
		rows := []Event{b, a}
		if test == "reused" {
			c := a
			c.Record = 2
			rows = append(rows, c)
		}
		if test == "duplicate" {
			rows = append(rows, a)
		}
		if test == "missing" {
			rows = rows[:1]
		}
		win := auditedWindows(rows, now)
		if (len(win) == 1) != (test == "valid") {
			t.Error(test, win)
		}
		if test == "valid" {
			s := localSample()
			s.windows = win
			s.starts = []launchRecord{{parseTime(a.When), labGame, "Security 4688", "", a.Record}}
			s.fallbackRuns()
			s.localLinks()
			if len(s.r.Runs) != 1 || s.r.Runs[0].End != b.When || !strings.Contains(s.r.Runs[0].Source, "4689") {
				t.Fatal(s.r.Runs)
			}
		}
	}
}
func TestPCAActivityNoAttribution(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	a := now.Add(-4 * time.Minute)
	p := "C:\\Users\\Private\\AppData\\Сборка.exe"
	row := p + "|" + a.Format("2006-01-02 15:04:05.000") + "\r\n"
	for _, b := range [][]byte{[]byte(row), append([]byte{255, 254}, text16(row)...), []byte("\xef\xbb\xbf" + row)} {
		r, ok := launchRows(b, now, 1)
		if !ok || len(r) != 1 || !r[0].at.Equal(a) || p != r[0].path {
			t.Fatal(r, ok)
		}
		s := localSample()
		s.addPCA(b)
		s.windows = []gameWindow{{"GTA5.exe", stamp(a.Add(-time.Minute)), stamp(now), 100, 104}}
		s.retain(p, "bin", "Корзина", a.Add(time.Minute))
		s.localLinks()
		if len(s.r.Evidence) != 1 {
			t.Fatal(s.r.Evidence)
		}
		e := s.r.Evidence[0]
		if e.Rule != "activity-residue" || e.Kind != "info" || e.Facts[0].Attribution != "computer" || strings.Contains(e.Fact, "Private") {
			t.Fatal(e)
		}
	}
	for _, b := range [][]byte{{0xff, 0xfe, 1}, []byte("truncated"), []byte(row + "\x00"), []byte(p + "|2099-01-01 01:01:01"), []byte("C:\\..\\bad.exe|1980-01-01 01:01:01"), make([]byte, 4<<20+1)} {
		if _, ok := launchRows(b, now, 7); ok {
			t.Fatal("accepted malformed PCA")
		}
	}
}
func TestReportRetainsRCBuild(t *testing.T) {
	s := localSample()
	s.finalizeSentinel(false)
	for _, v := range []string{build, priorBuild, "unrecognized"} {
		if v != build {
			asLegacy(&s.r, v)
		}
		b, _ := json.Marshal(s.r)
		r, err := importReport(b)
		if v == "unrecognized" {
			if err == nil {
				t.Fatal("unknown version")
			}
		} else if err != nil || r.Build != v {
			t.Fatal(v, err)
		}
	}
}
func TestLocalCollectorBounds(t *testing.T) {
	var buf boundedOutput
	if _, e := buf.Write(make([]byte, outputLimit+1)); e == nil || !buf.overflow || len(buf.data) != 0 {
		t.Fatal("overflow")
	}
	s := localSample()
	for _, p := range []string{"", "x", "\\\\host\\bad.exe", "C:\\a:b.exe", "C:\\dir\\..\\m.dll", "C:\\a\\\u202em.dll", "Z:\\dir.\\a.exe"} {
		if localKey(p) != "" {
			t.Fatal(p)
		}
	}
	for i := 0; i < 33; i++ {
		s.retain(labPath, "crash", "src", time.Now())
	}
	s.localLinks()
	if !s.trails.cut || len(s.r.Evidence) != 0 {
		t.Fatal("truncated")
	}
}
func usnPage(major uint16, high uint64) []byte {
	delta := 0
	if major == 3 {
		delta = 16
	}
	b := make([]byte, 96)
	le.PutUint32(b, 96)
	le.PutUint16(b[4:], major)
	le.PutUint64(b[8:], 77)
	le.PutUint64(b[16:], high)
	le.PutUint64(b[32+delta:], uint64(time.Now().Unix()+11644473500)*10000000)
	le.PutUint32(b[40+delta:], usnCreate|0x80000000)
	name := text16("lab.exe")
	le.PutUint16(b[56+delta:], uint16(len(name)))
	le.PutUint16(b[58+delta:], uint16(60+delta))
	copy(b[60+delta:], name)
	return b
}
func TestJournalReferences(t *testing.T) {
	var d journalDecoder
	a, ok := d.page(append(usnPage(3, 10), usnPage(2, 0)...), nil)
	b, ok2 := d.page(append(usnPage(3, 11), usnPage(3, 10)...), nil)
	if !ok || !ok2 || len(a) != 2 || len(b) != 2 || a[0].ref == a[1].ref || a[0].ref == b[0].ref || a[0].ref != b[1].ref || a[0].reason != 0x80000100 || a[0].at.IsZero() {
		t.Fatal(a, b)
	}
	if x, ok := journalRecords(usnPage(3, 0), map[uint64]string{77: h}); !ok || len(x) != 0 {
		t.Fatal("truncated identity")
	}
	for _, off := range []uint16{0, 60, 75, 77, 94, 65535} {
		p := usnPage(3, 0)
		le.PutUint16(p[74:], off)
		if _, ok := d.page(p, nil); ok {
			t.Fatal(off)
		}
	}
}
func FuzzJournal(f *testing.F) {
	f.Add(usnPage(2, 0))
	f.Add(usnPage(3, 23))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) <= 128<<10 {
			journalRecords(b, nil)
		}
	})
}
func FuzzLaunchRows(f *testing.F) {
	f.Add([]byte("C:\\Temp\\a.exe|2024-01-01 01:00:00.123"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) <= 1<<16 {
			launchRows(b, time.Now(), 7)
		}
	})
}
