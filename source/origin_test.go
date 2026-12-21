package main

import (
	"database/sql"
	"encoding/json"
	"nova/source/internal/catalog"
	"strings"
	"testing"
	"time"
)

func TestHostProjectionFromZone(t *testing.T) {
	for _, c := range []struct{ input, host, ref string }{
		{"[ZoneTransfer]\r\nHostUrl=https://cdn.0xcheats.net/private?q=test\r\nReferrerUrl=https://leetcheats.com/private", "0xcheats.net", "leetcheats.com"},
		{"[ZoneTransfer]\nHostUrl=https://0xcheats.net@other.test/?query=leetcheats.com", "", ""},
		{"[ZoneTransfer]\nHostUrl=https://leetcheats.com.test/\n[Other]\nHostUrl=https://leetcheats.com/", "", ""},
	} {
		a, b, ok := originHosts(strings.NewReader(c.input), catalog.Builtin.Domains)
		if !ok || a != c.host || b != c.ref {
			t.Fatal(a, b, ok)
		}
	}
}
func TestObservedUnload(t *testing.T) {
	s := sample()
	s.req.Mode = "game"
	s.req.Memory = true
	first := map[string]string{"lab.dll": h, "game.exe": gameHash}
	last := map[string]string{"game.exe": gameHash}
	s.compareFrames("1", now(), first, true)
	s.compareFrames("1", now(), last, false)
	s.compareFrames("2", now(), last, true)
	if len(s.r.Evidence) != 0 {
		t.Fatal(s.r)
	}
	s.compareFrames("1", now(), last, true)
	if len(s.r.Evidence) != 1 || s.r.Evidence[0].Kind != "info" {
		t.Fatal(s.r)
	}
}
func TestKeywordOnlyDownload(t *testing.T) {
	db, e := sql.Open("sqlite3", ":memory:")
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	_, e = db.Exec("create table downloads(target_path text, start_time integer, state integer)")
	if e != nil {
		t.Fatal(e)
	}
	for _, p := range []string{`C:\private\LeetCheats-Lab.zip`, `C:\0xcheats\harmless.exe`, `C:\private\Vanish-cheat.pdf`} {
		_, e = db.Exec("insert into downloads values (?,?,1)", p, time.Now().UnixMicro()+epoch)
		if e != nil {
			t.Fatal(e)
		}
	}
	s := sample()
	s.rules = catalog.Builtin
	s.req.Mode = "game"
	s.req.BrowserHistory = true
	s.downloadNames(s.ctx, db, "Chromium", time.Now().Add(-time.Hour).UnixMicro())
	b, _ := json.Marshal(s.r)
	v := string(b)
	if len(s.r.Evidence) != 1 || !strings.Contains(v, "leetcheats") || strings.Contains(v, "private") || strings.Contains(v, "Lab.zip") {
		t.Fatal(v)
	}
}
