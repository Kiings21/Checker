package main

import (
	_ "embed"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"time"
)

//go:embed collectors/registry.ps1
var registryScript string

// Query only metadata for snapshots, independent of the capped list of names.
func valueCount(root registry.Key, path string) (int, bool) {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		return 0, false
	}
	defer k.Close()
	ki, err := k.Stat()
	if err != nil {
		return 0, false
	}
	return int(ki.ValueCount), true
}

func uaCount() (int, bool) {
	k, err := openKey(registry.CURRENT_USER, uaPath, 0)
	if err != nil {
		return 0, false
	}
	defer k.Close()
	guids, ok := subKeys(k, 100)
	if !ok || len(guids) == 0 {
		return 0, false
	}
	total := 0
	for _, g := range guids {
		n, ok := valueCount(k, g+"\\Count")
		if !ok {
			return 0, false
		}
		total += n
	}
	return total, true
}

func countHistory() RegistryFrame {
	f := RegistryFrame{At: time.Now().UTC().Format(time.RFC3339Nano), Counts: map[string]int{}}
	for name, path := range map[string]string{"MUICache": muiPath, "PCA": pcaPath} {
		if n, ok := valueCount(registry.CURRENT_USER, path); ok {
			f.Counts[name] = n
		}
	}
	if n, ok := uaCount(); ok {
		f.Counts["UserAssist"] = n
	}
	return f
}

func (s *Scan) collectRegEvents() {
	if !s.deepGame() || s.ctx.Err() != nil {
		return
	}
	s.step("События удаления записей реестра", 87)
	u, e := windows.GetCurrentProcessToken().GetTokenUser()
	var log registryLog
	if e != nil || power(s.ctx, registryScript, u.User.Sid.String(), s.req.Days, &log) != nil {
		s.extra("Удаления в реестре · Sysmon 12", "Нет доступа к журналу или не удалось прочитать события. Доступны только полученные снимки.", false)
		return
	}
	s.acceptRegEvents(log)
}

//go:embed collectors/deletions.ps1
var deletionScript string

func (s *Scan) auditedHistory() {
	if s.ctx.Err() != nil {
		return
	}
	u, e := windows.GetCurrentProcessToken().GetTokenUser()
	var log Trace
	if e != nil || power(s.ctx, deletionScript, u.User.Sid.String(), s.req.Days, &log) != nil {
		s.availability("Security · аудит удаления", "Журнал не получен при текущих правах. Политика аудита не изменялась.", unavailable)
		return
	}
	s.counted("Security · аудит удаления", "События 4663 и 4660 текущей учётной записи. Охват зависит от настроек аудита отдельных объектов.", len(log.Events), !log.Cut)
	if log.Cut {
		s.omitPartial("audit")
	}
	s.auditDeletes(log.Events)
}
