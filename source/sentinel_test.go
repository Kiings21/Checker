package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"nova/source/internal/catalog"
	"strings"
	"testing"
	"time"
)

func TestAppBootstrap(t *testing.T) {
	for _, v := range []string{"admin", "player"} {
		prev := role
		role = v
		n := selfTest()
		role = prev
		if n != 0 {
			t.Fatal(v, n)
		}
	}
}
func TestAdminCannotCollect(t *testing.T) {
	prev := role
	role = "admin"
	defer func() { role = prev }()
	a := App{host: "127.0.0.1:8080", secret: "key"}
	for _, u := range []string{"/start", "/update", "/clear", "/export"} {
		r := httptest.NewRequest("POST", "http://"+a.host+u, nil)
		r.Header.Set("X-Nova", "key")
		r.Header.Set("Origin", "http://"+a.host)
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatal(u, w.Code)
		}
	}
}
func TestHostile(t *testing.T) {
	for _, s := range []string{"{}{}", "{\"x\":3,\"X\":4}", "[1,", strings.Repeat("[", 30) + strings.Repeat("]", 30), "{\"__proto__\":2}", "\"\\u202e\"", strings.Repeat("x", reportLimit+1)} {
		if checkJSON([]byte(s)) == nil {
			t.Fatal("accepted invalid JSON")
		}
	}
}
func TestNoLegacyVerdict(t *testing.T) {
	s := Scan{r: Report{Start: now(), ID: random(8), Mode: "game"}}
	s.add(Evidence{basis: signedLoad, Run: 1, Kind: "confirmed", Source: "Lab", Title: "Lab"})
	s.add(Evidence{basis: processContact, Kind: "review", Source: "Lab", Title: "Lab2"})
	s.finalizeSentinel(false)
	for _, v := range s.r.Evidence {
		if v.Kind != "info" {
			t.Fatal(v)
		}
	}
	if !s.r.Limited || s.r.Status == red {
		t.Fatal(s.r)
	}
}
func TestHistoryPairs(t *testing.T) {
	for _, variant := range []string{"valid", "clock", "rename", "unknown", "other", "reused", "missing"} {
		start := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
		at := func(n int) string { return stamp(start.Add(time.Duration(n) * time.Second)) }
		p := "C:\\Users\\private\\AppData\\lab.dll"
		game := "C:\\GTA5.exe"
		l := Event{ID: 7, Image: game, Guid: "game", Record: 2, When: at(1), Module: p, Hash: strings.Repeat("b", 64)}
		d := Event{ID: 26, Image: "clean.exe", File: p, Record: 3, When: at(21), Hash: l.Hash}
		if variant == "clock" {
			d.When = at(-30)
		}
		if variant == "rename" {
			d.File += ".dll"
		}
		if variant == "unknown" {
			d.Hash = ""
		}
		s := Scan{ctx: context.Background(), rules: catalog.Builtin, r: Report{Start: now(), ID: random(8), Mode: "game"}}
		s.targetEvents = []Event{{ID: 1, Image: game, Guid: "game", When: at(0), Record: 1, OtherUser: variant == "other"}, l, d}
		a := Event{ID: 4663, Image: "clean.exe", Channel: "session", Access: "1", PID: "9", When: at(20), Record: 10, File: p}
		b := a
		b.ID = 4660
		b.When = at(21)
		b.Record = 11
		rows := []Event{a, b}
		if variant == "reused" {
			rows = append(rows, a)
		}
		if variant == "missing" {
			rows = rows[:1]
		}
		s.auditDeletes(rows)
		if (len(s.r.Chain) == 1) != (variant != "other" && variant != "reused" && variant != "missing") {
			t.Fatal(variant, s.r.Chain)
		}
		s.traceModules()
		raw := fmt.Sprintf("AppPath=%s\r\nEventTime=%d\r\nLoadedModule[1]=%s\r\n", game, start.Unix()*10000000+116444736000000000, p)
		name, tm, mods := parseCrash([]byte(raw))
		if !tm.Equal(start) || len(mods) != 1 {
			t.Fatal(tm, mods)
		}
		s.correlateCrash(name, tm, mods)
		s.defenderLinks([]Event{{ID: 1116, Channel: "GameHack", File: p, Record: 8, When: at(3)}})
		s.finalizeSentinel(false)
		rawJSON, _ := json.Marshal(s.r)
		if strings.Contains(string(rawJSON), "private") {
			t.Fatal("path")
		}
		r, err := importReport(rawJSON)
		if err != nil {
			t.Fatal(err)
		}
		found := map[string]bool{}
		for _, v := range r.Evidence {
			if v.Kind == "review" {
				if !v.Fragile || len(v.Critical) != 2 {
					t.Fatal(v)
				}
				found[v.Rule] = true
			}
		}
		if found["crash-delete"] != (variant != "clock" && variant != "rename" && variant != "unknown") || found["module-alert"] != (variant != "other") {
			t.Fatal(variant, found, r.Evidence)
		}
	}
}
func TestCollectionRecovery(t *testing.T) {
	s := Scan{}
	if s.collect("x", func() { panic("malformed") }) || !s.collect("y", func() {}) || !s.r.Limited {
		t.Fatal("recovery")
	}
}
func FuzzWER(f *testing.F) {
	f.Add([]byte("AppPath=GTA5.exe"))
	f.Add([]byte{255, 254, 1})
	f.Fuzz(func(t *testing.T, b []byte) { parseCrash(b) })
}
func FuzzReport(f *testing.F) {
	f.Add([]byte("{}"))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = importReport(b) })
}
