package main

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReportTransport(t *testing.T) {
	s := localSample()
	s.source("проверка", "", true)
	s.r.Cases = []Case{{Name: "lab.exe", Observations: []SessionRow{{Detail: strings.Repeat("x", 33000)}}}}
	s.r.Runs = []GameRun{{Record: 9007199254740993, Game: "GTA5.exe", Start: now()}}
	s.add(Evidence{Source: "test", Title: "Test", Fact: "Test", Alternative: "lab"})
	s.finalizeSentinel(false)
	a := App{host: "127.0.0.1:8080", secret: "key"}
	a.state.Result = &s.r
	before, _ := json.Marshal(s.r)
	for _, test := range []string{"wrong", "full", "reduced"} {
		req := httptest.NewRequest("POST", "http://"+a.host+"/export", nil)
		req.Header.Set("X-Nova", a.secret)
		req.Header.Set("Origin", "http://"+a.host)
		if test != "wrong" {
			req.Header.Set("X-Report", s.r.ID)
		}
		if test == "reduced" {
			req.Header.Set("X-Compact", "1")
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		if test == "wrong" && w.Code != 409 || test == "full" && w.Code != 422 {
			t.Fatal(test, w.Code)
		}
		if test == "reduced" {
			r, err := importReport(w.Body.Bytes())
			if w.Code != 200 || err != nil || len(r.Cases) != 0 || !r.Limited || len(r.Evidence) != 1 || r.Runs[0].Record != 9007199254740993 {
				t.Fatal(w.Code, err)
			}
		}
	}
	after, _ := json.Marshal(s.r)
	if string(before) != string(after) {
		t.Fatal("local report modified by export")
	}
}
