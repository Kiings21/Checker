package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestHistoryGolden(t *testing.T) {
	at := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	rows := []change{{9007199254740993, 9, usnCreate, "a.exe", at}, {9007199254740994, 9, usnOld, "a.exe", at.Add(time.Second)}, {9007199254740995, 9, usnNew, "b.exe", at.Add(2 * time.Second)}, {9007199254740996, 9, usnDelete, "b.exe", at.Add(3 * time.Second)}}
	s := localSample()
	s.req.Days = 1
	s.volumeLifetimes("C:", rows, at.Add(time.Minute))
	s.volumeLifetimes("D:", rows, at.Add(time.Minute))
	s.finalizeSentinel(false)
	if len(s.r.Evidence) != 2 {
		t.Fatal("volume identity")
	}
	raw, err := s.r.transport(false)
	if err != nil {
		t.Fatal(err)
	}
	r, err := importReport(raw)
	if err != nil || r.Schema != 2 {
		t.Fatal(err)
	}
	h := r.Evidence[0].History
	if len(h) != 4 || h[0].Key == r.Evidence[1].History[0].Key {
		t.Fatal("merged")
	}
	b, _ := json.Marshal(h[3])
	const golden = `{"Source":"USN","Type":"deletion","Object":"b.exe","At":"2026-01-01T10:00:03Z","Key":"C:/9","Record":"9007199254740996"}`
	if string(b) != golden {
		t.Fatalf("%s", b)
	}
	for _, bad := range []string{strings.Replace(string(raw), "C:/9", "D:/9", 1), strings.Replace(string(raw), "9007199254740993", "9007199254740995", 1), strings.Replace(string(raw), `"schema_version":2`, `"schema_version":3`, 1), strings.Replace(string(raw), `"Object":"a.exe"`, `"Object":"C:\\Private\\a.exe"`, 1)} {
		if _, err := importReport([]byte(bad)); err == nil {
			t.Fatal("accepted invalid identity or schema")
		}
	}
	rows[2].ref = 10
	if journalHistory("C:", rows[0], rows[1], rows[2], rows[3]) != nil {
		t.Fatal("reused file ID")
	}
}
func TestLegacyGolden(t *testing.T) {
	raw := []byte(`{"Build":"1.2.0","Engine":"sentinel/1","ID":"0123456789abcdef","Mode":"game","Start":"2026-01-01T12:00:00Z","End":"2026-01-01T12:00:01Z","Evidence":[{"Title":"Удалён x.exe","Source":"старый отчёт","Fact":"x.exe","Alternative":"обновление"}]}`)
	r, err := importReport(raw)
	if err != nil || r.Schema != 1 || r.Build != "1.2.0" || len(r.Evidence) != 1 || len(r.Evidence[0].History) > 0 || r.Evidence[0].Kind != "info" {
		t.Fatal("legacy action inferred", err)
	}
}

// Synthetic legacy reports must omit both fields introduced in schema 2.
func asLegacy(r *Report, version string) {
	r.Build = version
	r.Schema = 0
	for i := range r.Evidence {
		r.Evidence[i].History = nil
	}
}
