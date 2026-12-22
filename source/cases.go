package main

import (
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

type GameRun struct {
	Record                                int64 `json:",omitempty"`
	Start, End, Game, Source, GUID        string
	Early, Before, Contacts, Loads, After int
}
type Case struct {
	product                           string
	Name, Hash                        string
	Observations                      []SessionRow
	Sessions                          int
	Prior                             int
	review, feature, linked, specific bool
	seen                              map[string]bool
	runs                              map[string]bool
}

func validHash(h string) bool {
	if len(h) != 64 {
		return false
	}
	_, e := hex.DecodeString(h)
	return e == nil
}
func (s *Scan) dossier(p, h string) *Case {
	if s.cases == nil {
		s.cases = map[string]*Case{}
	}
	k := "path:" + lowerPath(p)
	if validHash(h) {
		k = h
	} else {
		h = ""
	}
	if s.cases[k] == nil {
		s.cases[k] = &Case{Name: basename(p), Hash: h, seen: map[string]bool{}, runs: map[string]bool{}}
	}
	return s.cases[k]
}
func (c *Case) note(at, src, detail, name string) {
	key := at + src + detail + name
	if c.seen[key] {
		return
	}
	c.seen[key] = true
	if len(c.Observations) < 80 {
		c.Observations = append(c.Observations, SessionRow{at, basename(name), src, detail, ""})
	}
}
func (c *Case) link(guid string) { c.runs[guid] = true; c.Sessions = len(c.runs); c.linked = true }

func (s *Scan) investigations() {
	if s.ctx.Err() != nil {
		return
	}
	ev := append([]Event(nil), s.targetEvents...)
	sort.SliceStable(ev, func(i, j int) bool { return ev[i].Record < ev[j].Record })
	windows := lifetimes(ev)
	games := map[string]Event{}
	end := map[string]Event{}
	orig := map[string]Event{}
	list := []Event{}
	for _, v := range ev {
		t := parseTime(v.When)
		if t.IsZero() || t.After(time.Now()) || v.Guid == "" || v.Record <= 0 {
			continue
		}
		if v.ID == 1 && !v.OtherUser {
			orig[v.Guid] = v
			if gameImage(v.Image) && knownActor(v.Guid) && !windows[v.Guid].invalid {
				games[v.Guid] = v
				list = append(list, v)
			}
		}
		if v.ID == 5 {
			if g, ok := games[v.Guid]; ok && strings.EqualFold(v.Image, g.Image) && t.After(parseTime(g.When)) {
				end[v.Guid] = v
			}
		}
	}
	if len(list) > 40 {
		list = list[len(list)-40:]
		s.extra("История сеансов", "Показаны 40 последних запусков Sysmon.", false)
	}
	var contacts []gameContact
	for i := len(list) - 1; i >= 0; i-- {
		g := list[i]
		start := parseTime(g.When)
		stop := parseTime(end[g.Guid].When)
		r := GameRun{Record: g.Record, Start: g.When, End: end[g.Guid].When, Game: basename(g.Image), Source: sysref(g), GUID: g.Guid}
		touched := map[string]Event{}
		for _, v := range ev {
			if s.ctx.Err() != nil {
				return
			}
			t := parseTime(v.When)
			if t.IsZero() || t.After(time.Now()) {
				continue
			}
			if v.ID == 1 && !v.OtherUser && t.Before(start) && start.Sub(t) <= 2*time.Hour && v.Record < g.Record {
				if start.Sub(t) <= 30*time.Minute {
					r.Before++
				} else {
					r.Early++
				}
			}
			if v.Record <= g.Record || t.Before(start) {
				continue
			}
			if v.ID == 23 || v.ID == 26 {
				x, ok := touched[fileKey(v.File, v.Hash)]
				if !ok || v.Record <= x.Record || !validHash(v.Hash) || t.Before(parseTime(x.When)) {
					continue
				}
				after := !stop.IsZero() && t.After(stop)
				if after && t.Sub(stop) > 30*time.Minute || stop.IsZero() && t.Sub(parseTime(x.When)) > time.Hour {
					continue
				}
				if after {
					r.After++
				}
				s.relatedRemoval(x, v, v.Hash, g, after)
				delete(touched, fileKey(v.File, v.Hash))
				continue
			}
			if !stop.IsZero() && (t.After(stop) || v.Record >= end[g.Guid].Record) {
				continue
			}
			if v.ID == 7 && v.Guid == g.Guid && strings.EqualFold(v.Image, g.Image) && v.Module != "" {
				if len(s.rules.Manifests[g.Hash]) > 0 && validHash(v.Hash) {
					s.checkManifest(g.Image, map[string]string{lowerPath(g.Image): g.Hash, lowerPath(v.Module): v.Hash}, v.When, sysref(v))
				}
				r.Loads++
				if validHash(v.Hash) {
					touched[fileKey(v.Module, v.Hash)] = v
				}
				_, listed := s.rules.Files[v.Hash]
				_, downloaded := s.downloads[v.Hash]
				_, _, kw := s.keywordHit(basename(v.Module))
				if _, ok := s.rules.Tools[v.Hash]; ok {
					listed = true
				}
				if listed || downloaded || kw || s.cases[v.Hash] != nil {
					c := s.dossier(v.Module, v.Hash)
					c.link(g.Guid)
					c.note(v.When, sysref(v), "Модуль в "+r.Game+" · "+g.Guid, v.Module)
				}
			}
			if (v.ID != 8 && v.ID != 10) || v.TargetGuid != g.Guid || !strings.EqualFold(v.Target, g.Image) || v.Guid == g.Guid || v.Guid == "" || v.Image == "" {
				continue
			}
			mask, _ := strconv.ParseUint(v.Access, 0, 32)
			if v.ID == 10 && mask&0x3a == 0 {
				continue
			}
			x, ok := orig[v.Guid]
			if !ok || x.Record >= v.Record || parseTime(x.When).After(t) || !strings.EqualFold(x.Image, v.Image) {
				continue
			}
			r.Contacts++
			if s.deepGame() && validHash(x.Hash) && !s.trusted(x.Hash) && !isGame(x.Image) && (v.ID == 8 || writeAccess(v.Access)) {
				contacts = append(contacts, gameContact{x, v, g})
			}
			if validHash(x.Hash) {
				key := fileKey(x.Image, x.Hash)
				prior := touched[key]
				if v.ID == 8 || prior.ID != 8 && (writeAccess(v.Access) || !writeAccess(prior.Access)) {
					touched[key] = v
				}
			}
			c := s.dossier(x.Image, x.Hash)
			c.link(g.Guid)
			action := "Доступ " + v.Access
			if v.ID == 8 {
				action = "Создание потока"
			}
			c.note(v.When, sysref(v), action+" · "+r.Game+" · "+g.Guid, v.Image)
		}
		s.r.Runs = append(s.r.Runs, r)
	}
	if s.req.Deep {
		s.preGameRemovals(ev, list)
		if s.deepGame() {
			s.regContacts = contacts
			s.reviewContacts(contacts)
			s.linkCleanup(contacts, ev)
		}
	}
	s.archiveLinks(contacts)
	repeats := map[string]map[string]bool{}
	for _, v := range ev {
		if !s.req.Deep || v.ID != 1 || v.OtherUser || !validHash(v.Hash) || isGame(v.Image) || systemPath(v.Image) || s.trusted(v.Hash) {
			continue
		}
		t := parseTime(v.When)
		for _, g := range list {
			delta := parseTime(g.When).Sub(t)
			if delta > 0 && delta <= 30*time.Minute && v.Record < g.Record {
				if repeats[v.Hash] == nil {
					repeats[v.Hash] = map[string]bool{}
				}
				repeats[v.Hash][g.Guid] = true
			}
		}
	}
	for _, v := range ev {
		if v.ID != 1 || v.OtherUser || v.Guid == "" || parseTime(v.When).IsZero() || parseTime(v.When).After(time.Now()) || v.Record <= 0 {
			continue
		}
		c := s.cases[v.Hash]
		if c == nil {
			c = s.cases["path:"+lowerPath(v.Image)]
		}
		_, known := s.rules.Files[v.Hash]
		_, dl := s.downloads[v.Hash]
		_, _, kw := s.keywordHit(basename(v.Image))
		if _, ok := s.rules.Tools[v.Hash]; ok {
			known = true
		}
		if c == nil && len(repeats[v.Hash]) >= 3 {
			c = s.dossier(v.Image, v.Hash)
		}
		if c == nil && !known && !dl && !kw {
			continue
		}
		if c == nil {
			c = s.dossier(v.Image, v.Hash)
		}
		c.note(v.When, sysref(v), "Запуск · "+v.Guid, v.Image)
		child := v
		for depth := 0; depth < 3; depth++ {
			parent, ok := orig[child.ParentGuid]
			if !ok || parent.Record >= child.Record || !strings.EqualFold(child.ParentImage, parent.Image) || parseTime(parent.When).After(parseTime(child.When)) {
				break
			}
			c.note(parent.When, sysref(parent), "Родитель → "+basename(child.Image), parent.Image)
			child = parent
		}
		if c.feature && !s.trusted(v.Hash) && validHash(v.Hash) {
			for _, g := range list {
				t := parseTime(v.When)
				start := parseTime(g.When)
				if !t.After(start) && start.Sub(t) <= 30*time.Minute {
					c.note(g.When, sysref(g), "Запуск игры в пределах 30 минут", g.Image)
				}
			}
		}
	}
	// Separate a historical path observation from proof of the bytes that ran.
	pathHashes := map[string]string{}
	for p, h := range s.files {
		pathHashes[lowerPath(p)] = h
	}
	for _, l := range s.starts {
		if l.source == "Sysmon 1" || l.at.IsZero() || l.at.After(time.Now()) || !drivePath(l.path) {
			continue
		}
		h := pathHashes[lowerPath(l.path)]
		if c := s.cases[h]; c != nil {
			ref := l.source
			if l.record > 0 {
				ref += fmt.Sprintf(" · №%d", l.record)
			}
			detail := "Совпадает путь. Исторический хеш неизвестен"
			if l.source == "Windows" {
				detail = "Работает при проверке. Хеш относится к файлу на диске"
			}
			c.note(stamp(l.at), ref, detail, l.path)
		}
	}
	for _, m := range s.r.Modules {
		if c := s.cases[m.Hash]; c != nil {
			c.note(m.Last, "Снимок игры", "Совпадение файла по пути модуля", m.Name)
		}
	}
	for p, h := range s.files {
		if c := s.cases[h]; c != nil {
			c.note(now(), "Диск", "Текущее имя файла", p)
		}
	}
	for _, c := range s.cases {
		c.Prior = len(repeats[c.Hash])
		if d, ok := s.downloads[c.Hash]; ok {
			c.note(d.At, d.Profile, "Загрузка · "+d.Domain, c.Name)
		}
		if c.linked && c.product != "" && validHash(c.Hash) && !s.trusted(c.Hash) {
			c.review = true
			s.add(Evidence{Time: "", Source: "Сопоставление названия и Sysmon", Title: "Связь с игрой · " + c.product, Fact: c.Name + " · SHA-256 " + c.Hash + " · см. карточку программы", Alternative: "Идентичные байты связаны с сеансом. Название может быть подложным. Проверьте происхождение файла вручную.", Kind: "review"})
		}
		if c.linked && c.feature && c.specific && validHash(c.Hash) && !s.trusted(c.Hash) {
			c.review = true
			s.add(Evidence{Time: "", Source: "Сопоставление SHA-256 и Sysmon", Title: "Программа с признаками автоматизации связана с игрой", Fact: c.Name + " · " + c.Hash + " · см. карточку программы", Alternative: "Может быть оверлеем или инструментом доступности. Статический анализ не доказывает применение функции.", Kind: "review"})
		}
		if len(c.Observations) == 0 {
			continue
		}
		sort.SliceStable(c.Observations, func(i, j int) bool {
			return parseTime(c.Observations[i].Time).Before(parseTime(c.Observations[j].Time))
		})
		s.r.Cases = append(s.r.Cases, *c)
	}
	sort.Slice(s.r.Cases, func(i, j int) bool {
		a, b := s.r.Cases[i], s.r.Cases[j]
		if a.review != b.review {
			return a.review
		}
		if a.Sessions != b.Sessions {
			return a.Sessions > b.Sessions
		}
		if len(a.Observations) != len(b.Observations) {
			return len(a.Observations) > len(b.Observations)
		}
		return a.Name+a.Hash < b.Name+b.Hash
	})
	n := len(s.r.Cases)
	cut := n > 100
	if cut {
		s.r.Cases = s.r.Cases[:100]
	}
	for _, c := range s.r.Cases {
		if len(c.seen) > 80 {
			cut = true
		}
	}
	s.counted("Сеансы и программы", fmt.Sprintf("Запусков Sysmon %d · карточек %d. До 100 карточек и 80 записей в каждой.", len(list), n), len(list), !cut)
}
