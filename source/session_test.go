package main

import (
	"database/sql"
	"encoding/json"
	"nova/source/internal/catalog"
	"strings"
	"testing"
	"time"
)

func TestRecentStartsAndIsolation(t *testing.T) {
	s := sample()
	s.req.Deep = true
	s.req.After = true
	start := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	at := func(n int) string { return stamp(start.Add(time.Duration(n) * time.Second)) }
	s.targetEvents = []Event{
		{ID: 1, Record: 1, When: at(-1801), Image: "old.exe"},
		{ID: 1, Record: 2, When: at(-1800), Image: `C:\hidden\ok.exe`, Guid: "src", Hash: h},
		{ID: 1, Record: 3, When: at(-1), Image: "other.exe", OtherUser: true},
		{ID: 1, Record: 4, When: at(0), Image: "GTA5.exe", Guid: "T"},
		{ID: 1, Record: 5, When: at(1), Image: "late.exe"},
		{ID: 7, Record: 6, When: at(2), Image: "GTA5.exe", Guid: "X", Module: "other.dll", Hash: h},
		{ID: 7, Record: 7, When: at(3), Image: "GTA5.exe", Guid: "T", Module: "lab.dll", Hash: gameHash},
		{ID: 8, Record: 8, When: at(4), Target: "GTA5.exe", TargetGuid: "T", Image: `C:\hidden\ok.exe`, Guid: "src"},
		{ID: 10, Record: 9, When: at(4), Target: "other.exe", TargetGuid: "T", Access: "0x28", Image: "other.exe"},
		{ID: 26, Record: 10, When: at(6), File: `C:\hidden\ok.exe`, Hash: h, Image: "update.exe", Guid: "d"},
		{ID: 26, Record: 11, When: at(7), File: "lab.dll", Hash: gameHash, Image: "update.exe", Guid: "d"},
		{ID: 26, Record: 12, When: at(8), File: "other.dll", Hash: gameHash, Image: "update.exe", Guid: "d"},
	}
	s.timeline()
	s.r.finish(false)
	a := s.r.Session
	raw, _ := json.Marshal(s.r)
	if a == nil || a.GUID != "T" || len(a.Before) != 1 || a.Before[0].Name != "ok.exe" || len(a.Activity) != 4 || strings.Contains(string(raw), "hidden") || len(s.r.Evidence) != 1 || s.r.Status != green {
		t.Fatal(string(raw))
	}
}
func TestLiveSessionWrongPID(t *testing.T) {
	s := sample()
	s.liveName = "GTA5.exe"
	s.liveStart = time.Now().Add(-time.Minute)
	s.livePID = "10"
	s.targetEvents = []Event{{ID: 1, Record: 1, When: stamp(s.liveStart), Image: s.liveName, Guid: "x", PID: "11"}}
	s.timeline()
	if s.r.Session == nil || s.r.Session.GUID != "" {
		t.Fatal(s.r)
	}
}
func TestOnlyLauncherAndMissingEvents(t *testing.T) {
	s := sample()
	s.req.After = true
	s.targetEvents = []Event{{ID: 1, Record: 1, When: now(), Image: "ragemp.exe", Guid: "A"}}
	s.source("test", "", true)
	s.timeline()
	s.r.finish(false)
	if s.r.Complete || s.r.Status != "" || s.r.Session != nil {
		t.Fatal(s.r)
	}
}
func TestCrossDownloadRenamedAndPrivacy(t *testing.T) {
	p := t.TempDir() + "/History"
	db, err := sql.Open("sqlite3", p)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"create table downloads(id integer,end_time integer,state integer,hash blob)", "create table downloads_url_chains(id integer,url text)", "insert into downloads_url_chains values (1,'https://cdn.vanish-cheat.com/private?a=secret'),(2,'https://vanish-cheat.com.invalid/'),(3,'https://vanish-cheat.com/file')"} {
		if _, e := db.Exec(q); e != nil {
			t.Fatal(e)
		}
	}
	at := time.Now().Add(-time.Hour)
	_, err = db.Exec("insert into downloads values (1,?,1,x'"+h+"'),(2,?,1,x'"+gameHash+"'),(3,?,2,x'"+gameHash+"')", at.UnixMicro()+epoch, at.UnixMicro()+epoch, at.UnixMicro()+epoch)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	s := sample()
	s.rules = catalog.Builtin
	s.req.Cross = true
	s.history(p, "Chromium", false, 1)
	if len(s.downloads) != 1 || s.downloads[h].Domain != "vanish-cheat.com" {
		t.Fatal(s.r, s.downloads)
	}
	s.files = map[string]string{`C:\hidden\moved.bin`: h}
	s.targetEvents = []Event{{ID: 1, When: stamp(at.Add(-time.Hour)), Hash: h, Image: "before.exe"}, {ID: 1, Record: 2, When: now(), Hash: h, Image: "renamed.exe"}, {ID: 1, Record: 3, When: now(), Hash: gameHash, Image: "other.exe"}}
	s.crossLink()
	s.r.finish(false)
	b, _ := json.Marshal(s.r)
	if len(s.r.Evidence) != 2 || s.r.Status != yellow || !strings.Contains(string(b), "renamed.exe") {
		t.Fatal(string(b))
	}
	for _, x := range []string{"hidden", "private", "secret", "before.exe", "other.exe"} {
		if strings.Contains(string(b), x) {
			t.Fatal(x)
		}
	}
}
func TestRegistryTermsAreContext(t *testing.T) {
	s := sample()
	s.req.Mode = "dma"
	s.regTraces([]regItem{{Name: "vanish-cheat"}, {Name: "Xilinx Vivado"}})
	s.driverTraces([]regDriver{{Name: "MSI", Image: `C:\Program Files\Afterburner\RTCore64.sys`, Written: time.Now()}}, `C:\Windows`)
	s.hardware([]Device{{ID: `PCI\VEN_10EE&DEV_0000`, Compatible: `PCI\CC_0580`}})
	s.r.finish(false)
	if s.r.Status != green || len(s.r.Evidence) != 3 {
		t.Fatal(s.r)
	}
}
