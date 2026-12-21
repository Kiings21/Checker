package proof

import "testing"

func TestIndependence(t *testing.T) {
	for _, v := range []string{"pair", "duplicate", "same", "axis", "parent", "cycle", "capable", "missing", "three"} {
		a := Observation("A", "fs", "load", "a", "")
		b := Observation("B", "mem", "delete", "b", "")
		c := Observation("C", "audit", "alert", "c", "")
		switch v {
		case "duplicate":
			b = a
		case "same":
			b.Class = a.Class
		case "axis":
			b.Axis = a.Axis
		case "parent":
			a.Parents = []string{c.ID}
			b.Parents = []string{c.ID}
		case "cycle":
			a.Parents = []string{b.ID}
			b.Parents = []string{a.ID}
		case "capable":
			b.Action = "capable"
		case "missing":
			a.Parents = []string{"unknown"}
		}
		ids := []string{a.ID, b.ID}
		if v == "three" {
			ids = append(ids, c.ID)
		}
		r := Decide([]Fact{a, b, c}, ids)
		if r.Review != (v == "pair" || v == "three") || v == "pair" && len(r.Critical) != 2 || v == "three" && len(r.Critical) != 0 {
			t.Fatal(v, r)
		}
	}
}
