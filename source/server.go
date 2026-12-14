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
	"net/mail"
	"nova/internal/catalog"
	"os"
	"path/filepath"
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
	Keywords, Drivers, Tools, Manifests int

	Mode                                                    string
	Running, Watching                                       bool
	Progress                                                int
	Message, Warning, Key, Expiry                           string
	Log                                                     []string
	History                                                 []Report
	Result                                                  *Report
	Domains                                                 []string
	Version, Files, Devices, Games, Trusted, Code, Firmware int
}
type App struct {
	connected bool
	sync.Mutex
	host, secret, path string
	seen               time.Time
	local              Local
	state              State
	rules              catalog.Rules
	cancel             context.CancelFunc
	stop               chan struct{}
	protect            func([]byte, bool) ([]byte, error)
	run                func(*Scan)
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
	b, e := os.ReadFile(a.path)
	if os.IsNotExist(e) {
		return
	}
	if e == nil {
		b, e = a.protect(b, false)
	}
	var l Local
	if e != nil || json.Unmarshal(b, &l) != nil {
		a.state.Warning = "Не удалось прочитать локальную историю. Хранилище защищено от перезаписи."
		a.path = ""
		return
	}
	a.local = l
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
	if a.path == "" {
		return errors.New("локальное хранилище недоступно")
	}
	b, e := json.Marshal(l)
	if e == nil {
		b, e = a.protect(b, true)
	}
	if e != nil {
		return errors.New("не удалось защитить хранилище")
	}
	tmp, e := os.CreateTemp(filepath.Dir(a.path), "nova-*")
	if e != nil {
		return errors.New("нет доступа к каталогу")
	}
	defer os.Remove(tmp.Name())
	_, e = tmp.Write(b)
	if e == nil {
		e = tmp.Sync()
	}
	ce := tmp.Close()
	if e != nil || ce != nil || os.Rename(tmp.Name(), a.path) != nil {
		return errors.New("не удалось сохранить данные")
	}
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
	if !q.Consent || !(q.Mode == "game" || q.Mode == "dma" || q.Mode == "web") || (q.Days != 1 && q.Days != 7 && q.Days != 30) || q.Watch && q.After || (q.Watch || q.After) && q.Mode != "game" {
		return errors.New("проверьте режим, период и согласие")
	}
	if err := q.validateExtra(); err != nil {
		return err
	}
	if (q.Deep || q.Cross) && q.Mode != "game" {
		return errors.New("недопустимый режим")
	}
	if q.FirmwareHash != "" {
		if _, e := hex.DecodeString(q.FirmwareHash); e != nil || len(q.FirmwareHash) != 64 || q.Mode != "dma" {
			return errors.New("неверный хеш образа")
		}
	}
	if q.Email != "" {
		addresses := strings.Split(q.Email, ",")
		if len(addresses) > 5 {
			return errors.New("не более пяти адресов")
		}
		for i, x := range addresses {
			x = strings.TrimSpace(x)
			addresses[i] = x
			p, e := mail.ParseAddress(x)
			if q.Mode != "web" || !q.MailConsent || e != nil || p.Address != x || len(x) > 254 {
				return errors.New("проверьте адрес и согласие на включение в отчёт")
			}
		}
		q.Email = strings.Join(addresses, ", ")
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
	a.stop = make(chan struct{})
	a.state.Mode = q.Mode
	a.state.Running = true
	a.state.Watching = q.Watch
	a.state.Progress = 1
	a.state.Message = "Подготовка"
	a.state.Result = nil
	a.state.Log = nil
	scope := fmt.Sprintf("За %d дн.", q.Days)
	if q.Mode == "dma" {
		scope = "Текущее оборудование"
	} else if q.Mode == "game" {
		if q.After {
			scope += " · после игры"
		} else if q.Watch {
			scope += " · наблюдение"
		} else {
			scope += " · снимок"
		}
	}
	s := &Scan{req: q, ctx: ctx, rules: a.rules, stopWatch: a.stop, r: Report{Start: now(), Scope: scope, ID: random(8), Mode: q.Mode, Version: a.rules.Version, Email: q.Email}}
	if a.rules.Version > 1 {
		s.r.Publisher = a.local.Key
	}
	if q.Mode == "game" && q.After {
		for _, r := range a.local.History {
			if r.Mode == "game" && !r.Cancelled && len(r.Modules) > 0 && near(s.r.Start, r.End, time.Duration(q.Days)*24*time.Hour) {
				s.old = append(s.old, r)
			}
		}
	}
	if q.Mode == "dma" {
		for _, past := range a.local.History {
			if past.Mode == "dma" && len(past.Devices) > 0 && !past.Cancelled {
				s.previous = past.Devices
				s.previousBoard = past.Board
				break
			}
		}
	}
	s.notify = func(m string, p int) {
		a.Lock()
		defer a.Unlock()
		a.state.Progress = p
		a.state.Message = m
		if p >= 50 {
			a.state.Watching = false
		}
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
			s.r.finish(ctx.Err() != nil)
			a.state.Result = &s.r
			a.state.Running = false
			a.state.Watching = false
			a.state.Progress = 100
			if q.Save {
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
		if q.Cross {
			s.r.Scope += " · сопоставление загрузок"
		}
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
		a.run(s)
		if q.Mode == "game" && ctx.Err() == nil {
			s.investigations()
			s.fallbackRuns()
		}
		if q.Mode == "dma" {
			s.compareBoard(s.previousBoard)
		}
		if ctx.Err() == nil {
			s.step("Сопоставление доказательств", 98)
		}
	}()
	return nil
}
func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "same-origin")
	if r.Host != a.host {
		http.Error(w, "host", 403)
		return
	}
	if r.Method == "GET" {
		typ, ok := map[string]string{"/": "text/html", "/ui.css": "text/css", "/ui.js": "text/javascript", "/nova.svg": "image/svg+xml"}[r.URL.Path]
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
	var e error
	if a.state.Running && r.URL.Path != "/state" && r.URL.Path != "/ping" && r.URL.Path != "/cancel" && r.URL.Path != "/finish" {
		e = errors.New("уже идёт проверка")
	} else {
		switch r.URL.Path {
		case "/start":
			var q Request
			if json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&q) != nil {
				e = errors.New("проверьте данные")
			} else {
				e = a.start(q)
			}
		case "/cancel":
			if a.state.Running {
				a.cancel()
				a.state.Watching = false
			}
		case "/finish":
			if a.state.Watching {
				close(a.stop)
				a.state.Watching = false
			}
		case "/clear":
			l := a.local
			l.History = nil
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
	out.History = a.local.History
	out.Domains = a.rules.Domains
	out.Key = a.local.Key
	out.Version = a.rules.Version
	out.Files = len(a.rules.Files)
	out.Tools = len(a.rules.Tools)
	out.Manifests = len(a.rules.Manifests)
	out.Games = len(a.rules.Games)
	out.Devices = len(a.rules.Devices)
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
