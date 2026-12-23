package main

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"time"
)

func selfTest() int {
	a := &App{host: "127.0.0.1:8123", secret: random(32), seen: time.Now()}
	a.load()
	for _, path := range []string{"/", "/studio.js", "/studio.css", "/motion.js", "/investigation.js", "/review.js", "/ui.js", "/ui.css", "/nova.svg", "/inter.ttf", "/bold.ttf", "/state"} {
		method := "GET"
		if path == "/state" {
			method = "POST"
		}
		r := httptest.NewRequest(method, "http://"+a.host+path, nil)
		r.Header.Set("X-Nova", a.secret)
		r.Header.Set("Origin", "http://"+a.host)
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != 200 || w.Body.Len() == 0 {
			return 1
		}
		if path == "/state" && !strings.Contains(w.Body.String(), role) {
			return 2
		}
	}
	s := Scan{r: Report{Start: now(), Mode: "game", ID: random(8)}}
	s.finalizeSentinel(false)
	b, _ := json.Marshal(s.r)
	if _, err := importReport(b); err != nil {
		return 3
	}
	return 0
}
