package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
)

var le = binary.LittleEndian

func wideText(b []byte) string {
	var w []uint16
	for len(b) >= 2 && le.Uint16(b) != 0 {
		w = append(w, le.Uint16(b))
		b = b[2:]
	}
	return string(utf16.Decode(w))
}
func prefetchInfo(b []byte) (string, int, []time.Time) {
	if len(b) < 296 || string(b[4:8]) != "SCCA" || int(le.Uint32(b[12:])) != len(b) {
		return "", 0, nil
	}
	v := le.Uint32(b)
	if v != 26 && v != 30 && v != 31 {
		return "", 0, nil
	}
	name := wideText(b[16:76])
	if !strings.HasSuffix(strings.ToLower(name), ".exe") || strings.ContainsAny(name, `\/:`) {
		return "", 0, nil
	}
	var times []time.Time
	for i := 128; i < 192; i += 8 {
		t := fileTime(b[i:])
		if !t.IsZero() {
			times = append(times, t)
		}
	}
	count := 0
	switch le.Uint32(b[84:]) {
	case 296:
		count = int(le.Uint32(b[200:]))
	case 304:
		if len(b) >= 304 {
			count = int(le.Uint32(b[208:]))
		}
	}
	return name, count, times
}
func shimNames(b []byte) []string {
	var out []string
	for len(b) >= 14 && len(out) < 10000 {
		i := bytes.Index(b, []byte("10ts"))
		if i < 0 || len(b)-i < 14 {
			break
		}
		b = b[i:]
		n := int(le.Uint16(b[12:]))
		size := int(le.Uint32(b[8:]))
		if n > 0 && n <= 2048 && n%2 == 0 && size >= n+2 && size+12 <= len(b) {
			p := wideText(b[14 : 14+n])
			if programArtifact(p) {
				out = append(out, basename(p))
			}
			b = b[12+size:]
		} else {
			b = b[4:]
		}
	}
	return out
}

type change struct {
	ref    uint64
	reason uint32
	name   string
	at     time.Time
}

func journalRecords(b []byte, ids map[uint64]string) ([]change, bool) {
	var out []change
	for len(b) > 0 {
		if len(b) < 8 {
			return out, false
		}
		size := int(le.Uint32(b))
		if size < 60 || size > len(b) {
			return out, false
		}
		v := b[:size]
		b = b[size:]
		if le.Uint16(v[4:]) != 2 {
			return out, false
		}
		id := le.Uint64(v[8:])
		if ids[id] == "" {
			continue
		}
		n, off := int(le.Uint16(v[56:])), int(le.Uint16(v[58:]))
		if n == 0 || off < 60 || n%2 != 0 || n+off > size {
			return out, false
		}
		out = append(out, change{id, le.Uint32(v[40:]), wideText(v[off : off+n]), fileTime(v[32:])})
	}
	return out, true
}
func (s *Scan) addRenames(rows []change, ids map[uint64]string) {
	pending := map[uint64]change{}
	for _, v := range rows {
		if v.at.IsZero() || time.Since(v.at) < 0 || time.Since(v.at) > time.Duration(s.req.Days)*24*time.Hour {
			continue
		}
		if v.reason&0x1000 != 0 {
			pending[v.ref] = v
			continue
		}
		if v.reason&0x2000 == 0 {
			continue
		}
		old, ok := pending[v.ref]
		delete(pending, v.ref)
		if !ok || v.at.Before(old.at) || v.at.Sub(old.at) > time.Minute || old.name == v.name || !programArtifact(old.name) && !programArtifact(v.name) {
			continue
		}
		h := ids[v.ref]
		if !validHash(h) {
			continue
		}
		s.dossier(v.name, h).note(stamp(v.at), "NTFS · USN", "Прежнее имя · "+old.name+" · хеш относится к текущему файлу", v.name)
	}
}
func (s *Scan) fallbackRuns() {
	if !s.req.Deep {
		return
	}
	candidates := append([]launchRecord(nil), s.starts...)
	sort.SliceStable(candidates, func(i, j int) bool { return candidates[i].at.After(candidates[j].at) })
	for _, l := range candidates {
		if len(s.r.Runs) >= 40 {
			break
		}
		if l.source == "Sysmon 1" || !gameImage(l.path) || l.at.IsZero() || time.Since(l.at) < 0 || time.Since(l.at) > time.Duration(s.req.Days)*24*time.Hour {
			continue
		}
		found := false
		for _, g := range s.r.Runs {
			if strings.EqualFold(g.Game, basename(l.path)) && parseTime(g.Start).Sub(l.at).Abs() < time.Minute {
				found = true
				break
			}
		}
		if found {
			continue
		}
		r := GameRun{Start: stamp(l.at), Game: basename(l.path), Source: l.source}
		if l.record > 0 {
			r.Source += fmt.Sprintf(" · №%d", l.record)
		} else {
			r.Source += " · ориентир"
		}
		for _, x := range candidates {
			delta := l.at.Sub(x.at)
			if delta > 0 && delta <= 2*time.Hour {
				if delta <= 30*time.Minute {
					r.Before++
				} else {
					r.Early++
				}
			}
		}
		s.r.Runs = append(s.r.Runs, r)
	}
	sort.SliceStable(s.r.Runs, func(i, j int) bool { return parseTime(s.r.Runs[i].Start).After(parseTime(s.r.Runs[j].Start)) })
}
