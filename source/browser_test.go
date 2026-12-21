package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"nova/source/internal/catalog"
	"os"
	"strings"
	"testing"
	"time"
)

func fixture(t *testing.T, path string, ff bool) {
	db, e := sql.Open("sqlite3", path)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	run := func(q string, v ...any) {
		if _, e := db.Exec(q, v...); e != nil {
			t.Fatal(e)
		}
	}
	stamp := time.Now().UnixMicro()
	if ff {
		run("create table moz_places(id integer,url text)")
		run("create table moz_historyvisits(place_id integer,visit_date integer,visit_type integer)")
		run("insert into moz_places values(1,'https://leetcheats.com/file?private=1')")
		run("insert into moz_historyvisits values(1,?,7),(1,?,1)", stamp, stamp)
		return
	}
	stamp += epoch
	run("create table urls(id integer,url text)")
	run("create table visits(url integer,visit_time integer)")
	run("create table downloads(id integer,start_time integer)")
	run("create table downloads_url_chains(id integer,url text)")
	run("insert into urls values(1,'https://other.invalid/?private=vanish-cheat.com'),(2,'https://cdn.vanish-cheat.com/private'),(3,'https://leetcheats.com/expired')")
	run("insert into visits values(1,?),(2,?),(3,?)", stamp, stamp, stamp-40*86400000000)
	run("insert into downloads values(1,?)", stamp)
	run("insert into downloads_url_chains values(1,'https://leetcheats.com/private')")
}
func TestHistory(t *testing.T) {
	for _, ff := range []bool{false, true} {
		p := t.TempDir() + "/Тест #1.sqlite"
		fixture(t, p, ff)
		before, _ := os.ReadFile(p)
		s := &Scan{ctx: context.Background(), rules: catalog.Builtin}
		s.history(p, "Профиль", ff, 7)
		s.r.finish(false)
		raw, _ := json.Marshal(s.r)
		after, _ := os.ReadFile(p)
		if !s.r.Complete || len(s.r.Evidence) != 2 || s.r.Status != yellow || strings.Contains(string(raw), "private") || string(before) != string(after) {
			t.Fatalf("%v %s", ff, raw)
		}
	}
}
func TestMissingHistory(t *testing.T) {
	s := &Scan{ctx: context.Background()}
	p := t.TempDir() + "/absent"
	s.history(p, "test", false, 1)
	s.r.finish(false)
	if s.r.Status != "" || s.r.Complete {
		t.Fatal(s.r)
	}
	if _, e := os.Stat(p); !os.IsNotExist(e) {
		t.Fatal("created database")
	}
}
