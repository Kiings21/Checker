package main

import (
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"strings"
	"time"
)

// Compare two complete enumerations. Counts alone miss a delete+add with
// identical cardinality. A key write time is only a consistency check.
// https://learn.microsoft.com/windows/win32/api/winreg/nf-winreg-regenumvaluew
func stableNames(key registry.Key, maxNames int, sub bool) ([]string, bool) {
	before, err := key.Stat()
	if err != nil {
		return nil, false
	}
	count := int(before.ValueCount)
	read := valueNames
	if sub {
		count = int(before.SubKeyCount)
		read = subKeys
	}
	if count > maxNames {
		return nil, false
	}
	a, ok := read(key, maxNames)
	if !ok || len(a) != count {
		return nil, false
	}
	b, ok := read(key, maxNames)
	if !ok || len(b) != count {
		return nil, false
	}
	after, err := key.Stat()
	if err != nil || !before.ModTime().Equal(after.ModTime()) || after.ValueCount != before.ValueCount || after.SubKeyCount != before.SubKeyCount {
		return nil, false
	}
	seen := make(map[string]bool, count)
	for _, v := range a {
		if seen[v] {
			return nil, false
		}
		seen[v] = true
	}
	for _, v := range b {
		if !seen[v] {
			return nil, false
		}
		delete(seen, v)
	}
	return a, true
}
func (s *Scan) registryIndex() regIndex {
	idx := regIndex{From: time.Now(), Paths: map[string]pathSet{}}
	for _, store := range regStores {
		if s.ctx.Err() != nil {
			break
		}
		if paths, ok := s.indexStore(store); ok {
			idx.Paths[store] = paths
		}
	}
	idx.To = time.Now()
	return idx
}
func (s *Scan) indexStore(store string) (pathSet, bool) {
	root := map[string]string{"UserAssist": uaPath, "MUICache": muiPath, "PCA": pcaPath}[store]
	k, e := openKey(registry.CURRENT_USER, root, 0)
	if e != nil {
		return nil, false
	}
	defer k.Close()
	before, e := k.Stat()
	if e != nil {
		return nil, false
	}
	paths := pathSet{}
	left := 20000
	take := func(key registry.Key) bool {
		names, ok := stableNames(key, left, false)
		if !ok {
			return false
		}
		left -= len(names)
		for _, name := range names {
			if s.ctx.Err() != nil {
				return false
			}
			if path := registryProgram(store, name); path != "" {
				paths[path] = true
			}
		}
		return true
	}
	if store != "UserAssist" {
		return paths, take(k)
	}
	ids, ok := stableNames(k, 100, true)
	if !ok || len(ids) == 0 {
		return nil, false
	}
	for _, id := range ids {
		if strings.ContainsAny(id, "\\/") {
			return nil, false
		}
		child, e := registry.OpenKey(k, id+"\\Count", registry.QUERY_VALUE)
		if e != nil {
			return nil, false
		}
		ok := take(child)
		child.Close()
		if !ok {
			return nil, false
		}
	}
	after, e := k.Stat()
	return paths, e == nil && after.SubKeyCount == before.SubKeyCount && after.ModTime().Equal(before.ModTime())
}

// Resolve only fixed local folders of this account. Never create a directory,
// resolve arbitrary CLSIDs or follow links from a UserAssist value.
func userFolderMap() map[string]string {
	result := map[string]string{}
	for _, id := range []*windows.KNOWNFOLDERID{
		windows.FOLDERID_Desktop, windows.FOLDERID_Downloads, windows.FOLDERID_Documents,
		windows.FOLDERID_Profile, windows.FOLDERID_LocalAppData, windows.FOLDERID_LocalAppDataLow,
		windows.FOLDERID_RoamingAppData, windows.FOLDERID_UserProgramFiles,
	} {
		path, err := windows.KnownFolderPath(id, windows.KF_FLAG_DONT_VERIFY)
		if err == nil && localKey(path) != "" && localDisk(path) {
			result[strings.ToLower(windows.GUID(*id).String())] = path
		}
	}
	return result
}

// --self-test exercises the actual read-only enumeration on Windows.
// Read only the names in an OS version key. Never access a player profile.
func registrySelfTest() bool {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer key.Close()
	names, ok := stableNames(key, 20000, false)
	if !ok || len(names) == 0 {
		return false
	}
	_, accepted := stableNames(key, len(names)-1, false)
	return !accepted
}
