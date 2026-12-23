package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"nova/source/internal/catalog"

	"strings"
	"sync"
	"time"
)

//go:embed ui/*
var ui embed.FS

type Local struct {
	Packet  []byte
	Key     string
	History []Report
}
type State struct {
	Live                                liveCoverage
	Role, Build                         string
	Keywords, Drivers, Tools, Manifests int

	Mode                                                    string
	Running                                                 bool
	Progress                                                int
	Message, Warning, Key, Expiry                           string
	Log                                                     []string
	History                                                 []Report
	Result                                                  *Report
	Domains                                                 []string
	Version, Files, Devices, Games, Trusted, Code, Firmware int
}
type App struct {
	journal   *journalMark
	connected bool
	sync.Mutex
	host, secret, path string
	seen               time.Time
	local              Local
	state              State
	rules              catalog.Rules
	cancel             context.CancelFunc

	protect func([]byte, bool) ([]byte, error)
	run     func(*Scan)
}

func random(n int) string {
	b := make([]byte, n)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return hex.EncodeToString(b)
}
func (a *App) load() {
	a.rules = catalog.Builtin
	l := a.local
	if len(l.Packet) > 0 {
		r, _, e := catalog.Verify(l.Packet, l.Key, 1, time.Now())
		if e != nil {
			a.state.Warning = "Каталог недействителен или просрочен. Доступны встроенные домены."
			return
		}
		a.rules = r
	}
}
func (a *App) persist(l Local) error {
	// CONFLICT: the old DPAPI store wrote to the player profile. Session RAM only.
	a.local = l
	return nil
}
func (a *App) update(b []byte, key string) error {
	if a.local.Key != "" && a.local.Key != key {
		return errors.New("ключ не совпал с закреплённым")
	}
	prev := a.rules.Version
	if len(a.local.Packet) > 0 {
		old, _, _ := catalog.Verify(a.local.Packet, a.local.Key, 1, time.Now())
		prev = max(prev, old.Version)
	}
	r, fp, e := catalog.Verify(b, key, prev, time.Now())
	if e != nil {
		return e
	}
	if key == "" || key != fp {
		return errors.New("сверьте SHA-256 ключа с администратором")
	}
	l := a.local
	l.Packet = b
	l.Key = fp
	if e = a.persist(l); e != nil {
		return e
	}
	a.rules = r
	a.state.Warning = ""
	return nil
}
func (a *App) start(q Request) error {
	if (analystOnly || role == "admin") || q.BrowserHistory || q.Cross {
		return errors.New("Режим недоступен")
	}
	if !q.Consent || !(q.Mode == "game" || q.Mode == "dma") || (q.Days != 1 && q.Days != 7 && q.Days != 30) || q.Watch || q.After {
		return errors.New("проверьте режим, период и согласие")
	}
	if err := q.validateExtra(); err != nil {
		return err
	}
	if (q.Memory || q.Drives || q.Deep || q.Cross || q.BrowserHistory || q.MailConsent) && q.Mode != "game" {
		return errors.New("недопустимый режим")
	}
	if q.FirmwareHash != "" {
		if _, e := hex.DecodeString(q.FirmwareHash); e != nil || len(q.FirmwareHash) != 64 || q.Mode != "dma" {
			return errors.New("неверный хеш образа")
		}
	}
	if q.Email != "" || q.MailConsent {
		return errors.New("Адреса в отчёте отключены")
	}
	if a.rules.Version > 1 {
		if _, _, e := catalog.Verify(a.local.Packet, a.local.Key, 1, time.Now()); e != nil {
			a.rules = catalog.Builtin
			a.state.Warning = "Срок каталога истёк. Доступны встроенные домены."
			return errors.New("срок каталога истёк, проверьте параметры")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.cancel = cancel

	a.state.Mode = q.Mode
	a.state.Running = true

	a.state.Progress = 1
	a.state.Live = liveCoverage{}
	a.state.Message = "Подготовка"
	a.state.Result = nil
	a.state.Log = nil
	scope := fmt.Sprintf("За %d дн.", q.Days)
	if q.Mode == "dma" {
		scope = "Текущее оборудование"
	} else if q.Mode == "game" {
		scope += " · автоматическая проверка"
		if q.Drives {
			scope += " · локальные диски"
		}
	}
	s := &Scan{req: q, ctx: ctx, rules: a.rules, r: Report{Start: now(), Scope: scope, ID: random(8), Mode: q.Mode, Version: a.rules.Version, Email: q.Email}}
	if a.rules.Version > 1 {
		s.r.Publisher = a.local.Key
	}
	if q.Mode == "game" && q.Journal {
		s.priorUSN = a.journal
	}
	if s.deepGame() {
		s.priorRegistry = priorCounts(a.local.History, time.Now(), q.Days)
	}
	if q.Mode == "game" {
		for _, r := range a.local.History {
			if r.Mode == "game" && !r.Cancelled && len(r.Modules) > 0 && near(s.r.Start, r.End, time.Duration(q.Days)*24*time.Hour) {
				s.old = append(s.old, r)
			}
		}
	}
	if q.Mode == "dma" {
		for _, past := range a.local.History {
			if past.Mode == "dma" && past.Complete && len(past.Devices) > 0 && !past.Cancelled {
				s.previous = append([]Device(nil), past.Devices...)
				for j := range s.previous {
					s.previous[j].Fingerprint = fingerprint(s.previous[j])
				}
				s.previousBoard = past.Board
				break
			}
		}
	}
	s.notify = func(m string, p int) {
		a.Lock()
		defer a.Unlock()
		a.state.Progress = max(p, a.state.Progress)
		a.state.Live = s.previewCoverage()
		a.state.Message = m
		a.state.Log = append(a.state.Log, now()+"  "+m)
		if len(a.state.Log) > 12 {
			a.state.Log = a.state.Log[1:]
		}
	}
	go func() {
		defer cancel()
		defer func() {
			if recover() != nil {
				s.source("Ошибка обработки", "Сбор был прерван", false)
			}
			a.Lock()
			defer a.Unlock()
			s.safeFinish(ctx.Err() != nil)

			// Keep the report independent from Scan, which holds transient paths and events.
			report := s.r
			a.state.Result = &report
			a.state.Running = false

			a.state.Progress = 100
			if q.Save {
				if !s.r.Cancelled && s.currentUSN != nil {
					a.journal = s.currentUSN
				}
				l := a.local
				l.History = append([]Report{s.r}, l.History...)
				if len(l.History) > 15 {
					l.History = l.History[:15]
				}
				if e := a.persist(l); e != nil {
					a.state.Warning = e.Error()
				}
			}
		}()
		s.step("Согласие получено", 3)

		if q.Deep {
			s.r.Scope += " · расширенный поиск"
		}
		if q.Mode == "game" {
			if q.Analyze {
				s.r.Scope += " · анализ программ"
			}
			if q.Archives {
				s.r.Scope += " · архивы"
			}
			if q.Journal {
				s.r.Scope += " · NTFS"
			}
			s.selected()
		}
		if !s.collect("Основной сбор", func() { a.run(s) }) {
			return
		}
		if q.Mode == "game" && ctx.Err() == nil {
			s.collect("История модулей", s.traceModules)
			s.liveOrigins()
			s.collect("Сверка файлов", s.reconcileArtifacts)
			s.collect("Связи программ", s.investigations)
			if s.deepGame() {
				s.collect("Сопоставление записей реестра", func() { s.linkEntryLoss(s.regContacts) })
			}
			s.collect("История запусков", s.fallbackRuns)
			s.collect("Локальная сверка", s.localLinks)
			if s.deepGame() {
				s.cleanerContext()
			}
		}
		if s.driverLog != nil && ctx.Err() == nil {
			s.driverHistory(*s.driverLog)
		}
		if q.Mode == "dma" {
			s.compareBoard(s.previousBoard)
			s.compareSlots()
		}
		if ctx.Err() == nil {
			s.step("Сопоставление доказательств", 98)
		}
	}()
	return nil
}
func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "same-origin")
	if r.Host != a.host {
		http.Error(w, "host", 403)
		return
	}
	if r.Method == "GET" {
		typ, ok := map[string]string{"/": "text/html", "/ui.css": "text/css", "/studio.js": "text/javascript", "/studio.css": "text/css", "/motion.js": "text/javascript", "/investigation.js": "text/javascript", "/review.js": "text/javascript", "/ui.js": "text/javascript", "/nova.svg": "image/svg+xml", "/inter.ttf": "font/ttf", "/bold.ttf": "font/ttf"}[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		file := r.URL.Path
		if file == "/" {
			file = "/index.html"
		}
		b, e := ui.ReadFile("ui" + file)
		if e != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", typ+"; charset=utf-8")
		w.Write(b)
		return
	}
	if r.Method != "POST" || r.Header.Get("Origin") != "http://"+a.host || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Nova")), []byte(a.secret)) != 1 {
		http.Error(w, "forbidden", 403)
		return
	}
	a.Lock()
	defer a.Unlock()
	a.connected = true
	a.seen = time.Now()
	w.Header().Set("Content-Type", "application/json")
	if (analystOnly || role == "admin") && r.URL.Path == "/inspect" {
		b, err := io.ReadAll(io.LimitReader(r.Body, reportLimit+1))
		report, validation := importReport(b)
		if err != nil || validation != nil {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": errInput.Error()})
			return
		}
		json.NewEncoder(w).Encode(report)
		return
	}
	if (analystOnly || role == "admin") && r.URL.Path != "/ping" && r.URL.Path != "/state" {
		http.Error(w, "read only", 403)
		return
	}
	if r.URL.Path == "/export" {
		a.sendReport(w, r)
		return
	}
	var e error
	if a.state.Running && r.URL.Path != "/state" && r.URL.Path != "/ping" && r.URL.Path != "/cancel" {
		e = errors.New("уже идёт проверка")
	} else {
		switch r.URL.Path {
		case "/start":
			if analystOnly {
				http.Error(w, "read only", 403)
				return
			}
			var q Request
			if json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&q) != nil {
				e = errors.New("проверьте данные")
			} else {
				e = a.start(q)
			}
		case "/cancel":
			if a.state.Running {
				a.cancel()

			}
		case "/clear":
			l := a.local
			l.History = nil
			a.journal = nil
			e = a.persist(l)
			if e == nil {
				a.state.Result = nil
			}
		case "/update":
			var b []byte
			b, e = io.ReadAll(io.LimitReader(r.Body, (2<<20)+1))
			if e == nil {
				e = a.update(b, strings.ToLower(strings.TrimSpace(r.Header.Get("X-Key"))))
			}
		case "/ping":
			w.Write([]byte("{}"))
			return
		case "/state":
		default:
			http.NotFound(w, r)
			return
		}
	}
	if e != nil {
		w.WriteHeader(400)
		json.NewEncoder(w).Encode(map[string]string{"error": e.Error()})
		return
	}
	out := a.state
	out.Role = role
	out.Build = build
	out.History = nil
	out.Domains = a.rules.Domains
	out.Key = a.local.Key
	out.Version = a.rules.Version
	out.Files = len(a.rules.Files)
	out.Tools = len(a.rules.Tools)
	out.Manifests = len(a.rules.Manifests)
	out.Games = len(a.rules.Games)
	out.Devices = len(a.rules.Devices) + len(a.rules.DeviceProfiles)
	out.Expiry = a.rules.Expires
	out.Keywords = len(a.rules.Keywords)
	out.Drivers = len(a.rules.Drivers)
	if out.Keywords == 0 {
		out.Keywords = len(catalog.Builtin.Keywords)
	}
	if out.Drivers == 0 {
		out.Drivers = len(catalog.Builtin.Drivers)
	}
	out.Trusted = len(a.rules.Trusted)
	out.Code = len(a.rules.Code)
	out.Firmware = len(a.rules.Firmware)
	if out.Running {
		out.History = nil
	}
	json.NewEncoder(w).Encode(out)
}
