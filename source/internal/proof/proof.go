// Package proof evaluates normalized observations. It has no collectors,
// presentation code or access to the host. A rule cannot set its own severity.
package proof

import (
	"fmt"
	"sort"
	"time"
)

const Version = "sentinel/1"

type Fact struct {
	SHA256                                                           string `json:",omitempty"`
	ID, Source, Class, Axis, Object, Start, End, Action, Attribution string
	Acquired, Parser, Trust, Precision                               string
	Parents                                                          []string
}
type Result struct {
	Review   bool
	Critical []string
}

// A corroborating pair must differ on acquisition class and observation axis,
// and must not depend on the same primary observation. Cycles fail closed.
func Decide(facts []Fact, ids []string) Result {
	if len(facts) > 32 || len(ids) > 16 {
		return Result{}
	}
	index := map[string]Fact{}
	for _, v := range facts {
		if v.ID == "" || index[v.ID].ID != "" || v.Class == "" || v.Source == "" || v.Axis == "" || len(v.Parents) > 16 {
			return Result{}
		}
		if v.Start != "" {
			t, e := time.Parse(time.RFC3339, v.Start)
			u, f := time.Parse(time.RFC3339, v.End)
			if e != nil || f != nil || u.Before(t) {
				return Result{}
			}
		}
		index[v.ID] = v
	}
	classes := map[string]bool{}
	for _, v := range facts {
		classes[v.Class] = true
	}
	check := func(drop string) bool {
		memo := map[string]map[string]bool{}
		active := map[string]bool{}
		var roots func(string) map[string]bool
		roots = func(id string) map[string]bool {
			if active[id] {
				return nil
			}
			if m, ok := memo[id]; ok {
				return m
			}
			v, ok := index[id]
			if !ok || v.Class == drop {
				return nil
			}
			active[id] = true
			defer delete(active, id)
			m := map[string]bool{}
			memo[id] = nil
			if len(v.Parents) == 0 {
				m[v.Source+"\x00"+v.ID] = true
			}
			for _, p := range v.Parents {
				r := roots(p)
				if len(r) == 0 {
					return nil
				}
				for k := range r {
					m[k] = true
				}
			}
			memo[id] = m
			return m
		}
		for i, id := range ids {
			x := index[id]
			a := roots(id)
			if len(a) == 0 || x.Action != "observed" {
				continue
			}
			for _, other := range ids[:i] {
				y := index[other]
				if x.Class == y.Class || x.Axis == y.Axis || x.Source == y.Source || y.Action != "observed" {
					continue
				}
				b := roots(other)
				separate := len(b) > 0
				for k := range a {
					if b[k] {
						separate = false
					}
				}
				if separate {
					return true
				}
			}
		}
		return false
	}
	r := Result{Review: check("")}
	if r.Review {
		for c := range classes {
			if !check(c) {
				r.Critical = append(r.Critical, c)
			}
		}
		sort.Strings(r.Critical)
	}
	return r
}
func Observation(source, class, axis, object, at string) Fact {
	return Fact{ID: fmt.Sprintf("%s/%s/%s/%s/%s", class, source, axis, object, at), Source: source, Class: class, Axis: axis, Object: object, Start: at, End: at, Action: "observed", Attribution: "computer"}
}
