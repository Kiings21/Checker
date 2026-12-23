package main

import (
	"nova/source/internal/catalog"
	"regexp"
	"strings"
)

var processIDPattern = regexp.MustCompile(`(?i)\{?[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\}?`)
var userPathPattern = regexp.MustCompile(`(?i)[a-z]:[\\/][^\r\n·]*`)

// Keep identifiers useful within one report without carrying raw process GUIDs
// or unexpected local paths returned by metadata providers into the UI.
func (r *Report) hideIdentifiers() {
	clean := func(v string) string {
		v = unsafeFormat.ReplaceAllString(v, "�")
		v = userPathPattern.ReplaceAllString(v, "[локальный путь] ")
		return processIDPattern.ReplaceAllStringFunc(v, func(guid string) string {
			return "#" + catalog.Digest([]byte(r.ID + strings.ToLower(guid)))[:16]
		})
	}
	for i := range r.Constraints {
		c := &r.Constraints[i]
		c.Name = clean(c.Name)
		c.Reason = clean(c.Reason)
	}
	for i := range r.Summary {
		r.Summary[i] = clean(r.Summary[i])
	}
	r.Board = clean(r.Board)
	for i := range r.Log {
		r.Log[i] = clean(r.Log[i])
	}
	for i := range r.Sources {
		r.Sources[i].Name = clean(r.Sources[i].Name)
		r.Sources[i].Detail = clean(r.Sources[i].Detail)
	}
	for i := range r.Evidence {
		e := &r.Evidence[i]
		e.Fact = clean(e.Fact)
		e.Title = clean(e.Title)
		e.Source = clean(e.Source)
		e.Alternative = clean(e.Alternative)
		for j := range e.History {
			e.History[j].Object = clean(e.History[j].Object)
		}
		for j := range e.Facts {
			f := &e.Facts[j]
			f.Source = clean(f.Source)
			f.Object = clean(f.Object)
			f.ID = clean(f.ID)
		}
	}
	rows := func(list []SessionRow) {
		for i := range list {
			v := &list[i]
			v.Detail = clean(v.Detail)
			v.Name = clean(v.Name)
			v.Source = clean(v.Source)
		}
	}
	if s := r.Session; s != nil {
		s.GUID = clean(s.GUID)
		s.Source = clean(s.Source)
		s.Game = clean(s.Game)
		rows(s.Before)
		rows(s.Activity)
	}
	for i := range r.Runs {
		r.Runs[i].GUID = clean(r.Runs[i].GUID)
		r.Runs[i].Source = clean(r.Runs[i].Source)
		r.Runs[i].Game = clean(r.Runs[i].Game)
	}
	for i := range r.Cases {
		r.Cases[i].seen = nil
		r.Cases[i].runs = nil
		r.Cases[i].Name = clean(r.Cases[i].Name)
		rows(r.Cases[i].Observations)
	}
	for i := range r.Modules {
		r.Modules[i].Name = clean(r.Modules[i].Name)
		r.Modules[i].Signer = clean(r.Modules[i].Signer)
	}
	for i := range r.Chain {
		v := &r.Chain[i]
		v.Object = clean(v.Object)
		v.Actor = clean(v.Actor)
		v.Action = clean(v.Action)
		v.Origin = clean(v.Origin)
	}
	for i := range r.Devices {
		d := &r.Devices[i]
		for _, field := range []*string{&d.Name, &d.Class, &d.Service, &d.Driver, &d.Firmware, &d.ID, &d.Compatible, &d.Location, &d.Status, &d.Provider, &d.Signer, &d.FirmwareDate, &d.Bus, &d.Parent, &d.Remapping, &d.Problem, &d.Signed, &d.Profile} {
			*field = userPathPattern.ReplaceAllString(unsafeFormat.ReplaceAllString(*field, "�"), "[локальный путь]")
		}
	}
}
