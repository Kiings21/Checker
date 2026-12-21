package catalog

import (
	"errors"
	"regexp"
	"strings"
)

// A separate signed namespace keeps old Devices SHA-256 dictionaries readable.
type DeviceProfile struct {
	Revisions        []string
	Class, Reference string
}

var modelKey = regexp.MustCompile("^[0-9A-F]{4}:[0-9A-F]{4}:[0-9A-F]{8}$")
var hexByte = regexp.MustCompile("^[0-9A-F]{2}$")

func validateProfiles(m map[string]DeviceProfile) error {
	bad := errors.New("проверьте модель PCI, ревизии, базовый класс и источник эталона")
	if len(m) > 2000 {
		return bad
	}
	for k, p := range m {
		if !modelKey.MatchString(k) || !hexByte.MatchString(p.Class) || len(p.Revisions) == 0 || len(p.Revisions) > 256 || len(strings.TrimSpace(p.Reference)) < 6 || len(p.Reference) > 500 {
			return bad
		}
		seen := map[string]bool{}
		for _, v := range p.Revisions {
			if !hexByte.MatchString(v) || seen[v] {
				return bad
			}
			seen[v] = true
		}
	}
	return nil
}
