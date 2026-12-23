package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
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
		if v == 26 {
			return "", 0, nil
		}
		count = int(le.Uint32(b[200:]))
	case 304:
		if len(b) < 304 {
			return "", 0, nil
		}
		count = int(le.Uint32(b[208:]))
	default:
		return "", 0, nil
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
	usn    uint64
	ref    uint64
	reason uint32
	name   string
	at     time.Time
}

// NTFS references include the sequence number. Keep every byte of the
// V3 reference. Never mix them with a legacy 64-bit index from a file handle.
// https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-usn_record_v3
type journalRef struct {
	major     uint16
	low, high uint64
}
type journalDecoder struct{ tokens map[journalRef]uint64 }

func (d *journalDecoder) token(ref journalRef) uint64 {
	if d.tokens == nil {
		d.tokens = map[journalRef]uint64{}
	}
	if id, ok := d.tokens[ref]; ok {
		return id
	}
	id := uint64(len(d.tokens) + 1)
	d.tokens[ref] = id
	return id
}

// Legacy filtered callers supply native 64-bit file indexes. Production
// readers keep one decoder for the whole volume, across all pages.
func journalRecords(b []byte, ids map[uint64]string) ([]change, bool) {
	return new(journalDecoder).page(b, ids)
}
func (d *journalDecoder) page(b []byte, ids map[uint64]string) ([]change, bool) {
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
		major := le.Uint16(v[4:])
		ref := journalRef{major: major, low: le.Uint64(v[8:])}
		delta := 0
		switch major {
		case 2:
		case 3:
			if size < 76 {
				return out, false
			}
			ref.high = le.Uint64(v[16:])
			delta = 16
		default:
			return out, false
		}
		n, off := int(le.Uint16(v[56+delta:])), int(le.Uint16(v[58+delta:]))
		if n == 0 || n > 510 || off < 60+delta || off%2 != 0 || n%2 != 0 || n+off > size {
			return out, false
		}
		name := wideText(v[off : off+n])
		if name == "" || strings.ContainsRune(name, utf8.RuneError) || strings.ContainsAny(name, `\/:`) || len(utf16.Encode([]rune(name)))*2 != n {
			return out, false
		}
		if ids == nil && (!programArtifact(name) || le.Uint32(v[52+delta:])&0x10 != 0) {
			continue
		}
		id := ref.low
		if ids != nil {
			if major != 2 || ids[id] == "" {
				continue
			}
		} else {
			if ref.low == 0 && ref.high == 0 {
				continue
			}
			id = d.token(ref)
		}
		out = append(out, change{le.Uint64(v[24+delta:]), id, le.Uint32(v[40+delta:]), name, fileTime(v[32+delta:])})
	}
	return out, true
}
func (s *Scan) addRenames(rows []change, ids map[uint64]string) {
	pending := map[uint64]change{}
	for _, v := range rows {
		if v.at.IsZero() || time.Since(v.at) < 0 || time.Since(v.at) > time.Duration(s.req.Days)*24*time.Hour {
			continue
		}
		if v.reason&lifeMask == usnOld {
			pending[v.ref] = v
			continue
		}
		if v.reason&lifeMask != usnNew {
			delete(pending, v.ref)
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
		if label, _ := s.product(old.name); label != "" {
			s.add(Evidence{Time: stamp(v.at), Source: "NTFS · USN", Tag: "cleanup", Title: "Прежнее название · " + label, Fact: old.name + " → " + v.name, Alternative: "Хеш относится к текущему файлу. Состав файла при переименовании неизвестен.", Kind: "info"})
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
		if l.source != "Security 4688" {
			for _, w := range s.windows {
				if strings.EqualFold(w.Game, basename(l.path)) && parseTime(w.Start).Sub(l.at).Abs() <= 3*time.Second {
					found = true
					break
				}
			}
		}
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
