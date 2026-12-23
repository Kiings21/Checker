package main

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// These are source records, never additional votes in evaluate. A process
// reference and an NTFS reference live in separate namespaces, even in one finding.
// Record numbers are strings so the JSON viewer cannot round 64-bit USNs.
type primaryEvent struct {
	Source, Type, Object, At, Key, Record string
}

var journalTokenRE = regexp.MustCompile(`^[A-Z]:/[1-9][0-9]{0,19}$`)

func safeName(s string) bool {
	return s != "" && s != "." && s != ".." && len(s) <= 1024 && !strings.ContainsAny(s, "\\/:\r\n\x00") && !unsafeFormat.MatchString(s)
}
func processHistory(x Event) []primaryEvent {
	if x.ID != 1 || x.OtherUser || x.Record <= 0 || !knownActor(x.Guid) || parseTime(x.When).IsZero() || !safeName(basename(x.Image)) {
		return nil
	}
	id := strconv.FormatInt(x.Record, 10)
	return []primaryEvent{{"Sysmon 1", "execution", basename(x.Image), x.When, "process/" + id, id}}
}

var chainTypes = []string{"creation", "old_name", "rename", "deletion"}

func journalHistory(drive string, a, b, c, d change) []primaryEvent {
	// ref is an opaque token assigned to the entire V2/V3 reference (including
	// sequence) by the per-volume decoder. The journal must be continuous.
	key := fmt.Sprintf("%s/%d", strings.ToUpper(drive), a.ref)
	if !journalTokenRE.MatchString(key) {
		return nil
	}
	var out []primaryEvent
	var prev uint64
	for i, v := range []change{a, b, c, d} {
		if !safeName(v.name) || v.ref != a.ref || v.at.IsZero() || v.usn <= prev || v.usn>>63 != 0 {
			return nil
		}
		out = append(out, primaryEvent{"USN", chainTypes[i], v.name, v.at.UTC().Format(time.RFC3339Nano), key, strconv.FormatUint(v.usn, 10)})
		prev = v.usn
	}
	return out
}
func (r *Report) migrate() bool {
	// Legacy builds do not supply object keys. Do not recover actions by
	// interpreting titles, filenames or the wording of human-readable summaries.
	if r.Schema == 0 && r.Build != build {
		r.Schema = 1
	}
	if (r.Schema != 1 && r.Schema != 2) || (r.Build == build) != (r.Schema == 2) {
		return false
	}
	for _, e := range r.Evidence {
		h := e.History
		if len(h) == 0 {
			continue
		}
		if r.Schema != 2 || r.Mode != "game" || len(h) > 5 {
			return false
		}
		var prev uint64
		for i, p := range h {
			n, err := strconv.ParseUint(p.Record, 10, 63)
			if err != nil || n == 0 || strconv.FormatUint(n, 10) != p.Record || parseTime(p.At).IsZero() || !safeName(p.Object) {
				return false
			}
			if i == 0 && p.Source == "Sysmon 1" {
				if p.Type != "execution" || p.Key != "process/"+p.Record || len(e.Facts) == 0 || e.Facts[0].Axis != "thread" || !strings.EqualFold(e.Facts[0].Object, p.Object) {
					return false
				}
				continue
			}
			if p.Source != "USN" || n <= prev || !journalTokenRE.MatchString(p.Key) {
				return false
			}
			prev = n
		}
		if h[0].Source == "Sysmon 1" {
			h = h[1:]
		}
		if len(h) == 0 {
			continue
		}
		if len(h) != 4 || !strings.EqualFold(h[0].Object, h[1].Object) || !strings.EqualFold(h[2].Object, h[3].Object) || strings.EqualFold(h[1].Object, h[2].Object) {
			return false
		}
		for i, p := range h {
			if p.Type != chainTypes[i] || p.Key != h[0].Key {
				return false
			}
		}
	}
	return true
}
