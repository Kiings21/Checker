package main

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"nova/source/internal/catalog"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func text16(v string) []byte {
	var out []byte
	for _, u := range utf16.Encode([]rune(v)) {
		out = le.AppendUint16(out, u)
	}
	return out
}
func TestPFVersions(t *testing.T) {
	for _, ver := range []uint32{26, 30, 31} {
		b := make([]byte, 304)
		le.PutUint32(b, ver)
		copy(b[4:], "SCCA")
		le.PutUint32(b[12:], 304)
		copy(b[16:], text16("LAB.EXE"))
		le.PutUint32(b[84:], 304)
		le.PutUint32(b[208:], 3)
		le.PutUint64(b[128:], uint64(time.Now().Unix()+11644473600)*10000000)
		name, n, ts := prefetchInfo(b)
		if name != "LAB.EXE" || n != 3 || len(ts) != 1 {
			t.Fatal(name, n, ts)
		}
		if n, _, _ := prefetchInfo(b[:228]); n != "" {
			t.Fatal(n)
		}
	}
}
func TestUSNBounded(t *testing.T) {
	var buf []byte
	for i, name := range []string{"old.exe", "new.exe", "unrelated.exe"} {
		b := make([]byte, 100)
		le.PutUint32(b, 100)
		le.PutUint16(b[4:], 2)
		le.PutUint64(b[8:], 77)
		if i == 2 {
			le.PutUint64(b[8:], 22)
		}
		le.PutUint64(b[32:], uint64(time.Now().Unix()+11644473590+int64(i))*10000000)
		le.PutUint32(b[40:], 0x1000<<i)
		w := text16(name)
		le.PutUint16(b[56:], uint16(len(w)))
		le.PutUint16(b[58:], 60)
		copy(b[60:], w)
		buf = append(buf, b...)
	}
	ids := map[uint64]string{77: h}
	rows, ok := journalRecords(buf, ids)
	if !ok || len(rows) != 2 {
		t.Fatal(rows)
	}
	s := sample()
	s.req.Days = 1
	s.addRenames(rows, ids)
	if len(s.cases) != 1 || !strings.Contains(s.cases[h].Observations[0].Detail, "old.exe") {
		t.Fatal(s.cases)
	}
	if _, ok := journalRecords(buf[:93], ids); ok {
		t.Fatal("truncated")
	}
}
func TestShimNames(t *testing.T) {
	b := make([]byte, 14)
	copy(b, "10ts")
	w := text16(`C:\sensitive\app.exe`)
	le.PutUint32(b[8:], uint32(len(w)+2))
	le.PutUint16(b[12:], uint16(len(w)))
	v := shimNames(append(b, w...))
	if len(v) != 1 || v[0] != "app.exe" {
		t.Fatal(v)
	}
}
func TestThreeContainers(t *testing.T) {
	const content = "Nova RP - inert test only"
	z := t.TempDir() + "/test.zip"
	f, _ := os.Create(z)
	zw := zip.NewWriter(f)
	w, _ := zw.Create("private/lab.py")
	w.Write([]byte(content))
	zw.Close()
	f.Close()
	for _, ext := range []string{".zip", ".7z", ".rar"} {
		p := "testdata/lab" + ext
		if ext == ".zip" {
			p = z
		}
		f, e := os.Open(p)
		if e != nil {
			t.Fatal(e)
		}
		st, _ := f.Stat()
		r := unpack(f, st.Size(), ext)
		f.Close()
		if r.Partial || len(r.Entries) != 1 || r.Entries[0].Hash != catalog.Digest([]byte(content)) || r.Entries[0].Name != "lab.py" {
			t.Fatal(ext, r)
		}
	}
}
func TestCorrelatedRuns(t *testing.T) {
	s := sample()
	s.rules = catalog.Builtin
	s.req.Deep = true
	s.classify("moved.exe", h, "lab", Traits{Input: true, Game: true, Visual: true, Repeat: true})
	for i := 0; i < 3; i++ {
		start := time.Now().Add(time.Duration(i-4) * time.Hour)
		at := func(m int) string { return stamp(start.Add(time.Duration(m) * time.Minute)) }
		base := int64(10 * i)
		g := fmt.Sprint("game", i)
		x := "source" + g
		s.targetEvents = append(s.targetEvents,
			Event{ID: 1, Record: base + 1, Guid: "p" + g, Image: `C:\private\parent.exe`, When: at(-5)},
			Event{ID: 1, Record: base + 2, Guid: x, Image: "renamed.exe", Hash: h, When: at(-2), ParentGuid: "p" + g, ParentImage: `C:\private\parent.exe`},
			Event{ID: 1, Record: base + 3, Guid: g, Image: "GTA5.exe", When: at(0)},
			Event{ID: 8, Record: base + 4, Guid: x, Image: "renamed.exe", TargetGuid: g, Target: "GTA5.exe", When: at(1)},
			Event{ID: 5, Record: base + 5, Guid: g, Image: "GTA5.exe", When: at(5)},
			Event{ID: 26, Record: base + 6, File: "renamed.exe", Image: "delete.exe", Hash: h, When: at(8)})
	}
	s.investigations()
	s.r.finish(false)
	raw, _ := json.Marshal(s.r)
	v := string(raw)
	if len(s.r.Runs) != 3 || len(s.r.Cases) != 1 || s.r.Cases[0].Prior != 3 || s.r.Cases[0].Sessions != 3 || s.r.Runs[0].After != 1 || s.r.Status != yellow || strings.Contains(v, "private") || !strings.Contains(v, "parent.exe") {
		t.Fatal(v)
	}
}
func TestNoUncorroboratedAutomation(t *testing.T) {
	s := sample()
	s.rules = catalog.Builtin
	s.source("test", "", true)
	s.classify("lab.exe", h, "lab", traits([]byte("imagegrab.grab sendinput")))
	s.targetEvents = []Event{{ID: 1, Guid: "x", When: now(), Hash: h, Record: 1, Image: "lab.exe"}, {ID: 8, Guid: "x", When: now(), Target: "GTA5.exe", TargetGuid: "wrong", Image: "lab.exe", Record: 2}}
	s.investigations()
	s.r.finish(false)
	if s.r.Status != green || len(s.r.Cases) != 1 || s.r.Cases[0].Sessions != 0 {
		t.Fatal(s.r)
	}
}
func TestExtraPermissions(t *testing.T) {
	for _, q := range []Request{{Mode: "dma", Analyze: true}, {Mode: "web", Journal: true}, {Mode: "game", Baseline: "{}"}, {Mode: "game", Inputs: []Selected{{"document.docx", lab}}}} {
		if q.validateExtra() == nil {
			t.Fatal(q)
		}
	}
}
func TestImportedActivityIsNotLaunch(t *testing.T) {
	s := sample()
	s.req.Days = 1
	s.activityCSV([]byte("Timestamp,Application,User\n" + now() + ",C:\\private\\GTA5.exe,hidden\n"))
	s.investigations()
	b, _ := json.Marshal(s.r)
	if len(s.r.Cases) != 1 || len(s.r.Runs) > 0 || strings.Contains(string(b), "private") || strings.Contains(string(b), "hidden") {
		t.Fatal(string(b))
	}
}
func TestUntrustedBoardReport(t *testing.T) {
	s := sample()
	s.source("fixture", "", true)
	s.r.Board = "lab2"
	s.req.Mode = "dma"
	s.req.Baseline = `{"Mode":"dma","Board":"lab1","Devices":[{"Location":"A","Profile":"` + h + `"}]}`
	s.r.Devices = []Device{{Location: "A", Profile: gameHash}}
	if s.req.validateExtra() != nil {
		t.Fatal("validation")
	}
	s.compareBoard("")
	s.r.finish(false)
	if s.r.Status != green || len(s.r.Evidence) != 2 {
		t.Fatal(s.r)
	}
}

func TestBuildScopedManifest(t *testing.T) {
	s := sample()
	ok := catalog.Digest([]byte("allowed"))
	s.rules.Manifests = map[string]map[string][]string{gameHash: {"lab.dll": {ok}}}
	s.rules.Version = 2
	s.rules.Expires = stamp(time.Now().Add(time.Hour))
	s.rules.Domains = []string{"example.org"}
	if err := catalog.Validate(s.rules, 1, time.Now()); err != nil {
		t.Fatal(err)
	}
	frame := map[string]string{"c:\\game\\gta5.exe": gameHash, "c:\\game\\lab.dll": ok, "c:\\other\\lab.dll": h}
	s.checkManifest("C:\\Game\\GTA5.exe", frame, now(), "lab")
	if len(s.r.Evidence) != 0 {
		t.Fatal(s.r)
	}
	frame["c:\\game\\lab.dll"] = catalog.Digest([]byte("changed"))
	s.checkManifest("C:\\Game\\GTA5.exe", frame, now(), "lab")
	if len(s.r.Evidence) != 1 || s.r.Evidence[0].Kind != "review" {
		t.Fatal(s.r)
	}
	s.rules.Manifests[gameHash]["lab.dll"] = []string{h}
	if catalog.Validate(s.rules, 1, time.Now()) == nil {
		t.Fatal("banned conflict")
	}
}
