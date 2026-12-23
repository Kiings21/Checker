package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// Set by the release build. The analyst binary cannot initiate collection.

const build = "1.3.0"
const previousUI = "1.2.0"
const previousPatch = "1.1.1"
const registryBuild = "1.1.0"
const stableBuild = "1.0.0"
const priorBuild = "1.0.0-rc1"
const reportLimit = 12 << 20

var reportID = regexp.MustCompile("^[0-9a-f]{16}$")
var unsafeFormat = regexp.MustCompile("[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f\\x7f\\p{Cf}]")
var errInput = errors.New("Нужен целый отчёт Sentinel в JSON. Проверьте формат, размер и версию файла.")

// Token walk ahead of typed decoding: reject aliases and malicious nesting
// before untrusted values can reach either the renderer or the rule engine.
func checkJSON(b []byte) error {
	if len(b) > reportLimit || !utf8.Valid(b) {
		return errInput
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	budget := 400000
	var visit func(int) error
	visit = func(depth int) error {
		budget--
		if depth > 16 || budget < 0 {
			return errInput
		}
		v, e := d.Token()
		if e != nil {
			return errInput
		}
		switch x := v.(type) {
		case string:
			if len(x) > 32768 || unsafeFormat.MatchString(x) {
				return errInput
			}
		case json.Delim:
			seen := map[string]bool{}
			for n := 0; d.More(); n++ {
				if n >= 20000 {
					return errInput
				}
				if x == '{' {
					k, err := d.Token()
					key, ok := k.(string)
					if err != nil || !ok || len(key) > 512 || unsafeFormat.MatchString(key) {
						return errInput
					}
					key = strings.ToLower(key)
					if seen[key] || key == "__proto__" || key == "constructor" || key == "prototype" {
						return errInput
					}
					seen[key] = true
				}
				if visit(depth+1) != nil {
					return errInput
				}
			}
			if _, err := d.Token(); err != nil {
				return errInput
			}
		}
		return nil
	}
	if visit(0) != nil {
		return errInput
	}
	if _, e := d.Token(); e != io.EOF {
		return errInput
	}
	return nil
}
func importReport(b []byte) (Report, error) {
	var r Report
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if checkJSON(b) != nil || d.Decode(&r) != nil || !reportID.MatchString(r.ID) || r.Engine != "sentinel/1" || (r.Build != build && r.Build != previousUI && r.Build != previousPatch && r.Build != registryBuild && r.Build != stableBuild && r.Build != priorBuild) || r.Mode != "game" && r.Mode != "dma" || parseTime(r.Start).IsZero() || parseTime(r.End).Before(parseTime(r.Start)) || len(r.Evidence) > 500 || len(r.Devices) > 1500 || len(r.Modules) > 1500 || len(r.Sources) > 5000 {
		return Report{}, errInput
	}
	if !r.migrate() || !r.validRegChanges() {
		return Report{}, errInput
	}
	// Do not trust an imported verdict, coverage counters or action instructions.
	for i := range r.Sources {
		v := &r.Sources[i]
		switch v.State {
		case checked, empty:
			v.OK = true
		case partial, unavailable, notApplicable:
			v.OK = false
		default:
			return Report{}, errInput
		}
	}
	for i := range r.Evidence {
		v := &r.Evidence[i]
		if len(v.Facts) > 16 {
			return Report{}, errInput
		}
		wrongMode := (r.Mode == "dma") != (v.Rule == "pci-install")
		incompleteCatalog := v.Rule == "catalog-frame" && (r.Build == priorBuild || !r.frameSupport(*v))
		evaluate(v, r.Cancelled || wrongMode || incompleteCatalog || v.Rule == "thread-registry-removal" && !r.supportsRegFinding(*v))
		if v.Title == "" || v.Source == "" || v.Alternative == "" || v.Kind != "review" && v.Kind != "info" {
			return Report{}, errInput
		}
	}
	originalBuild := r.Build
	end := r.End
	if len(r.Runs) > 1024 || len(r.Chain) > 5000 {
		return Report{}, errInput
	}
	r.Status = ""
	r.Coverage = nil
	r.recount()
	r.Email = ""
	r.Log = nil
	r.finish(r.Cancelled)
	r.End = end
	r.Build = originalBuild
	r.summarize()
	return r, nil
}

type record struct {
	At, Object, Action, Origin, Hash, Actor string
	Run                                     int64
}

func (s *Scan) traceModules() {
	windows := lifetimes(s.targetEvents)
	deleted := indexDeletes(s.targetEvents)
	for _, v := range s.targetEvents {
		if v.ID != 7 || !validHash(v.Hash) || !windows[v.Guid].contains(v) || v.Module == "" {
			continue
		}
		run := windows[v.Guid].start.Record
		d, removed := deleted.next(v.Module, v.Hash, v, 24*time.Hour)
		_, marked := s.rules.Files[v.Hash]
		if !removed && !marked {
			continue
		}
		if len(s.r.Chain) >= 1000 {
			s.extra("История модулей", "Достигнут лимит связанных событий.", false)
			return
		}
		s.r.Chain = append(s.r.Chain, record{v.When, basename(v.Module), "Загрузка в " + basename(v.Image), sysref(v), v.Hash, "", run})
		if removed {
			actor := ""
			if d.Image != "" {
				actor = basename(d.Image)
			}
			s.r.Chain = append(s.r.Chain, record{d.When, basename(d.File), "Удаление по тому же пути и SHA-256", sysref(d), d.Hash, actor, run})
		}
	}
}
func (s *Scan) defenderLinks(rows []Event) {
	for _, d := range rows {
		if d.ID == 1116 && d.Record > 0 && gameFamily(d.Channel) {
			s.retain(d.File, "alert", fmt.Sprintf("Defender 1116 №%d", d.Record), parseTime(d.When))
		}
	}
	life := lifetimes(s.targetEvents)
	byFile := map[string][]Event{}
	for _, v := range s.targetEvents {
		if v.ID == 7 && validHash(v.Hash) && life[v.Guid].contains(v) && !s.trusted(v.Hash) {
			k := lowerPath(v.Module)
			byFile[k] = append(byFile[k], v)
		}
	}
	for _, d := range rows {
		if d.ID != 1116 || d.Record <= 0 || d.Channel == "" || len(d.File) < 4 || lowerPath(d.File)[1:3] != ":\\" {
			continue
		}
		var match Event
		for _, v := range byFile[lowerPath(d.File)] {
			if near(d.When, v.When, 5*time.Minute) && !parseTime(d.When).After(time.Now()) {
				if match.ID != 0 {
					match = Event{}
					break
				}
				match = v
			}
		}
		if match.ID == 0 {
			continue
		}
		s.add(Evidence{Rule: "module-alert", Facts: []observation{sysFact(match, "load", match.Module), obs(fmt.Sprintf("Defender 1116 №%d", d.Record), "defender", "alert", basename(d.File), d.When)}, basis: defenderMatch, Kind: "review", Run: life[match.Guid].start.Record, Title: "Defender и загрузка модуля игры", Source: fmt.Sprintf("Defender 1116 №%d + %s", d.Record, sysref(match)), Time: d.When, Fact: basename(match.Module) + " · " + d.Channel + " · загрузка " + match.When + " · SHA-256 из Sysmon " + match.Hash, Alternative: "Возможны ошибочная классификация защиты, замена файла или разрешённая модификация. Сверьте хеш и карантин. Совпали путь и время, содержимое Defender не подтверждено."})
	}
}
