package main

// Availability describes the source, independently of its findings.
// OK remains compatible with older consumers. It never counts skipped input.
type Coverage struct{ Checked, Empty, Partial, Unavailable, NotApplicable int }

const (
	checked       = "checked"
	empty         = "empty"
	partial       = "partial"
	unavailable   = "unavailable"
	notApplicable = "na"
)

func (s *Scan) availability(name, detail, state string) {
	s.r.Sources = append(s.r.Sources, Source{Name: name, Detail: detail, State: state, Optional: true, OK: state == checked || state == empty})
}
func (s *Scan) counted(name, detail string, n int, complete bool) {
	state := checked
	switch {
	case !complete && n == 0:
		state = unavailable
	case !complete:
		state = partial
	case n == 0:
		state = empty
	}
	s.availability(name, detail, state)
}
func (s *Scan) dependent(name, detail string, eligible bool) {
	if eligible {
		s.extra(name, detail, true)
	} else {
		s.availability(name, detail, notApplicable)
	}
}
func (r *Report) tally() {
	c := &Coverage{}
	for i := range r.Sources {
		v := &r.Sources[i]
		if v.State == "" {
			if v.OK {
				v.State = checked
			} else {
				v.State = unavailable
			}
		}
		switch v.State {
		case checked:
			c.Checked++
		case empty:
			c.Empty++
		case partial:
			c.Partial++
		case notApplicable:
			c.NotApplicable++
		default:
			c.Unavailable++
		}
	}
	r.Coverage = c
}

// A running scan has no final denominator. Publish a copy of the totals and
// a few redacted names. Never expose the scanner's mutable source slice.
type liveCoverage struct {
	Read, Partial, Unavailable int
	Gaps                       []string
}

func (s *Scan) previewCoverage() liveCoverage {
	var c liveCoverage
	var redacted Report
	for _, v := range s.r.Sources {
		switch {
		case v.State == notApplicable:
			continue
		case v.State == partial:
			c.Partial++
		case v.State == unavailable || !v.OK:
			c.Unavailable++
		default:
			c.Read++
			continue
		}
		if len(redacted.Sources) < 5 {
			redacted.Sources = append(redacted.Sources, Source{Name: v.Name})
		}
	}
	redacted.hideIdentifiers()
	for _, v := range redacted.Sources {
		c.Gaps = append(c.Gaps, v.Name)
	}
	return c
}
