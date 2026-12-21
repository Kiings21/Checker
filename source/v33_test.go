package main

import (
	"context"
	"database/sql"
	"errors"
	"nova/source/internal/catalog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func automaticSample() *Scan {
	s := sample()
	s.req = Request{Mode: "game", Memory: true, Deep: true, Days: 7}
	s.r.Mode = "game"
	return s
}
func Test33AutomaticLifecycle(t *testing.T) {
	for _, tc := range []struct {
		name  string
		procs []string
		want  int
	}{
		{"late", []string{"ragemp.exe", "GTA5.exe", ""}, 1}, {"early", []string{"ragemp_v.EXE", "", ""}, 1}, {"all", []string{"GTA5.exe", "GTA5.exe", "GTA5.exe"}, 3}, {"launcher", []string{"ragemp.exe", "cmd.exe", "fakegta5.exe"}, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			s := automaticSample()
			l := liveAudit{}
			calls := 0
			for _, p := range tc.procs {
				l.probe(s, map[uint32]string{34: p}, nil, func(uint32) (int, int, int, bool) { calls++; return 2, 0, 9, true })
			}
			l.finalize(s)
			s.r.finish(false)
			if calls != tc.want || s.r.Stats.Snapshots != int64(tc.want) || s.r.Complete != (calls > 0) || s.req.After != (tc.want == 0) {
				t.Fatal(s.r)
			}
		})
	}
}
func Test33PartialAndDenied(t *testing.T) {
	for _, n := range []int{0, 2} {
		s := automaticSample()
		l := liveAudit{}
		l.probe(s, map[uint32]string{44: "GTA5.exe"}, nil, func(uint32) (int, int, int, bool) { return 0, 1, n, false })
		l.finalize(s)
		s.r.finish(false)
		if s.r.Status != "" || s.r.Complete || s.req.After || (s.r.Coverage.Partial == 1) != (n > 0) || s.r.Coverage.Unavailable+s.r.Coverage.Partial != 1 {
			t.Fatal(s.r)
		}
	}
	s := automaticSample()
	l := liveAudit{}
	l.probe(s, nil, errors.New("denied"), nil)
	l.finalize(s)
	s.source("history", "", true)
	s.r.finish(false)
	if s.r.Complete || !s.req.After {
		t.Fatal(s.r)
	}
}
func Test33DisabledOrCancelled(t *testing.T) {
	for _, disable := range []bool{false, true} {
		s := automaticSample()
		ctx, cancel := context.WithCancel(s.ctx)
		s.ctx = ctx
		if disable {
			s.req.Memory = false
		} else {
			cancel()
		}
		l := liveAudit{}
		l.probe(s, map[uint32]string{34: "GTA5.exe"}, nil, nil)
		if l.passes > 0 {
			t.Fatal("unexpected access")
		}
		l.finalize(s)
		s.r.finish(!disable)
		cancel()
		if s.r.Complete || s.r.Status != "" {
			t.Fatal(s.r)
		}
	}
}
func Test33Coverage44(t *testing.T) {
	s := automaticSample()
	for i := 0; i < 18; i++ {
		s.source("read", "", true)
	}
	for i := 0; i < 10; i++ {
		s.counted("empty", "", 0, true)
		s.dependent("prior", "", false)
	}
	for i := 0; i < 3; i++ {
		s.counted("cut", "", 3, false)
		s.counted("denied", "", 0, false)
	}
	s.r.finish(false)
	if len(s.r.Sources) != 44 || *s.r.Coverage != (Coverage{18, 10, 3, 3, 10}) || !s.r.Complete {
		t.Fatal(s.r)
	}
	for _, v := range s.r.Sources {
		if v.OK != (v.State == checked || v.State == empty) {
			t.Fatal(v)
		}
	}
	d := Report{Mode: "dma"}
	d.finish(false)
	if d.Coverage != nil {
		t.Fatal("unexpected DMA change")
	}
}
func Test33BrowserEmptyHash(t *testing.T) {
	path := filepath.Join(t.TempDir(), "History")
	db, e := sql.Open("sqlite3", path)
	if e != nil {
		t.Fatal(e)
	}
	for _, query := range []string{"create table downloads(id integer,end_time integer,state integer,hash blob)", "create table downloads_url_chains(id integer,url text)"} {
		if _, e = db.Exec(query); e != nil {
			t.Fatal(e)
		}
	}
	db.Close()
	s := automaticSample()
	s.req.Cross = true
	s.history(path, "profile", false, 7)
	if len(s.r.Sources) != 1 || !s.r.Sources[0].OK || s.r.Sources[0].State != empty {
		t.Fatal(s.r.Sources)
	}
}
func Test33VolumePriorityAndBounds(t *testing.T) {
	dir := t.TempDir()
	for _, file := range []string{"private.txt", "aaa.EXE", "vanish-ragemp.DLL", "skip.sys"} {
		if err := os.WriteFile(filepath.Join(dir, file), lab, 0600); err != nil {
			t.Fatal(err)
		}
	}
	s := automaticSample()
	s.scanVolume(dir, nil, func(st os.FileInfo) bool { return st.Name() == "skip.sys" }, int64(len(lab)), 40)
	v := s.r.Volumes[0]
	if v.Candidates != 2 || v.Hashed != 1 || v.Skipped != 1 || v.Limited != 1 || s.r.Sources[0].State != partial {
		t.Fatal(v, s.r)
	}
	var match bool
	for _, e := range s.r.Evidence {
		if e.Kind == "review" && strings.Contains(e.Fact, "vanish-ragemp.DLL") {
			match = true
		}
		if e.Kind == "confirmed" || strings.Contains(e.Fact, "private") {
			t.Fatal(e)
		}
	}
	if !match {
		t.Fatal(s.r)
	}
	s.scanVolume(filepath.Join(dir, "missing"), nil, nil, 0, 40)
	if s.r.Sources[1].State != unavailable {
		t.Fatal(s.r)
	}
}
func Test33LateGameSeparateBudget(t *testing.T) {
	s := automaticSample()
	s.bytes = 4 << 30
	p := filepath.Join(t.TempDir(), "lab.dll")
	if err := os.WriteFile(p, lab, 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.file(p, "test"); ok {
		t.Fatal("budget")
	}
	if hash, ok := s.file(p, "Путь модуля игры"); !ok || h != hash {
		t.Fatal("late game missed")
	}
}
func Test33CodeJoin(t *testing.T) {
	code := catalog.Digest([]byte("synthetic section"))
	other := catalog.Digest([]byte("repack"))
	for _, tc := range []struct {
		name, fileHash, code string
		want                 bool
	}{
		{"Vanish-RAGEMP.exe", other, code, true}, {"leet.dll", other, code, false}, {"1337.exe", other, code, false}, {"vanishragemp.exe", other, h, false}, {"vanishragemp.exe", gameHash, code, false}, {"abc.dll", other, code, false}} {
		s := automaticSample()
		s.r.Modules = []Module{{Name: "abc.dll", Hash: h, Code: code, Last: now()}}
		s.archiveItems = []archiveItem{{"test", EntryInfo{Name: tc.name, Hash: tc.fileHash, Code: tc.code}}}
		s.reconcileArtifacts()
		if (len(s.r.Evidence) > 0) != tc.want || tc.want && s.r.Evidence[0].Kind != "review" {
			t.Fatal(tc, s.r)
		}
	}
}
func Test33TimedDeletion(t *testing.T) {
	path := "C:/Users/lab/temp/abc.dll"
	start := time.Now().Add(-time.Minute)
	at := func(n int) string { return stamp(start.Add(time.Duration(n) * time.Second)) }
	for _, tc := range []struct {
		p, hash        string
		delta          int
		complete, want bool
	}{
		{path, h, 2, true, true}, {path, h, 2, false, false}, {path, h, 15, true, false}, {path, h, -1, true, false}, {path + "2", h, 1, true, false}, {path, gameHash, 2, true, false}} {
		s := automaticSample()
		s.compareFrames("1", at(0), map[string]string{lowerPath(path): h, "gta5.exe": gameHash}, true)
		s.compareFrames("1", at(10), map[string]string{"gta5.exe": gameHash}, tc.complete)
		s.targetEvents = []Event{{ID: 26, Record: 5, File: tc.p, Hash: tc.hash, When: at(tc.delta)}}
		s.reconcileArtifacts()
		s.r.finish(false)
		if (s.r.Status == yellow) != tc.want || s.r.Status == red {
			t.Fatal(tc, s.r)
		}
	}
}
