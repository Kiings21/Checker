package main

import (
	"fmt"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"io"
	"strings"
	"time"
	"unsafe"
)

func openKey(root registry.Key, path string, extra uint32) (registry.Key, error) {
	return registry.OpenKey(root, path, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS|extra)
}

// ReadValueNames and ReadSubKeyNames return io.EOF when fewer than the limit
// exist. That is the normal, complete outcome, so it is converted into a flag.
func valueNames(k registry.Key, limit int) ([]string, bool) {
	n, e := k.ReadValueNames(limit + 1)
	return n[:min(len(n), limit)], len(n) <= limit && (e == nil || e == io.EOF)
}
func subKeys(k registry.Key, limit int) ([]string, bool) {
	n, e := k.ReadSubKeyNames(limit + 1)
	return n[:min(len(n), limit)], len(n) <= limit && (e == nil || e == io.EOF)
}
func regString(k registry.Key, name string) string {
	v, _, e := k.GetStringValue(name)
	if e != nil {
		return ""
	}
	return v
}
func regDword(k registry.Key, name string) (uint64, bool) {
	v, _, e := k.GetIntegerValue(name)
	return v, e == nil
}

// deviceMap maps \Device\HarddiskVolumeN to drive letters, so BAM paths can be checked on disk.
func deviceMap() map[string]string {
	out := map[string]string{}
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("QueryDosDeviceW")
	for c := 'A'; c <= 'Z'; c++ {
		drive := string(c) + ":"
		name, e := windows.UTF16PtrFromString(drive)
		if e != nil {
			continue
		}
		buf := make([]uint16, 1024)
		n, _, _ := proc.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		if n != 0 {
			out[strings.ToLower(windows.UTF16ToString(buf))] = drive
		}
	}
	return out
}
func dosPath(n string, dev map[string]string) string {
	parts := strings.SplitN(n, "\\", 4)
	if len(parts) < 4 {
		return n
	}
	if drive, ok := dev[strings.ToLower("\\"+parts[1]+"\\"+parts[2])]; ok {
		return drive + "\\" + parts[3]
	}
	return n
}

const (
	muiPath = `Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache`
	uaPath  = `Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist`
	pcaPath = `Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store`
)

func readMUI(st *regStats) []regItem {
	k, e := openKey(registry.CURRENT_USER, muiPath, 0)
	if e != nil {
		return nil
	}
	defer k.Close()
	names, full := valueNames(k, 20000)
	var out []regItem
	const suffix = ".FriendlyAppName"
	for _, n := range names {
		if len(n) <= len(suffix) || !strings.EqualFold(n[len(n)-len(suffix):], suffix) {
			continue
		}
		path := n[:len(n)-len(suffix)]
		out = append(out, regItem{Source: "MUICache", Path: path, Name: regString(k, n), Company: regString(k, path+".ApplicationCompany")})
	}
	st.MUIRead = full
	st.MUI = len(out)
	return out
}

func readUserAssist(st *regStats) []regItem {
	root, e := openKey(registry.CURRENT_USER, uaPath, 0)
	if e != nil {
		return nil
	}
	defer root.Close()
	guids, complete := subKeys(root, 100)
	complete = complete && len(guids) > 0
	var out []regItem
	for _, g := range guids {
		k, e := openKey(root, g+`\Count`, 0)
		if e != nil {
			complete = false
			continue
		}
		names, full := valueNames(k, 20000)
		complete = complete && full
		for _, n := range names {
			name := rot13(n)
			if strings.HasPrefix(name, "UEME_") {
				continue
			}
			it := regItem{Source: "UserAssist", Dated: true}
			if drivePath(name) {
				it.Path = name
			} else {
				it.Name = name
			}
			if b, _, e := k.GetBinaryValue(n); e == nil {
				it.assistData(b)
			} else {
				complete = false
			}
			out = append(out, it)
		}
		k.Close()
	}
	st.UARead = complete
	st.UserAssist = len(out)
	return out
}

// readBAM needs rights that a standard account does not have. Without them the
// store is reported as unavailable, never as empty.
func readBAM(st *regStats, dev map[string]string) []regItem {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil
	}
	sid := u.User.Sid.String()
	var out []regItem
	readable, complete := false, true
	for _, store := range []string{"bam", "dam"} {
		for _, folder := range []string{`\State\UserSettings\`, `\UserSettings\`} {
			k, e := openKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+store+folder+sid, 0)
			if e != nil {
				if e != registry.ErrNotExist {
					complete = false
				}
				continue
			}
			names, full := valueNames(k, 20000)
			readable = true
			complete = complete && full
			for _, n := range names {
				if !strings.HasPrefix(strings.ToLower(n), `\device\`) {
					continue
				}
				if b, _, e := k.GetBinaryValue(n); e == nil {
					out = append(out, regItem{Source: strings.ToUpper(store), Path: dosPath(n, dev), Dated: true, When: fileTime(b)})
				} else {
					complete = false
				}
			}
			k.Close()
		}
	}
	st.BAMReadable = readable && complete
	st.BAM = len(out)
	return out
}

func readLayers(st *regStats) []regItem {
	var out []regItem
	for _, root := range []registry.Key{registry.CURRENT_USER, registry.LOCAL_MACHINE} {
		k, e := openKey(root, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers`, 0)
		if e != nil {
			continue
		}
		names, _ := valueNames(k, 5000)
		for _, n := range names {
			if drivePath(n) {
				out = append(out, regItem{Source: "AppCompatFlags Layers", Path: n})
			}
		}
		k.Close()
	}
	st.Layers = len(out)
	return out
}

func readPCA(st *regStats) []regItem {
	k, e := openKey(registry.CURRENT_USER, pcaPath, 0)
	if e != nil {
		return nil
	}
	defer k.Close()
	names, full := valueNames(k, 5000)
	var out []regItem
	for _, n := range names {
		if drivePath(n) {
			out = append(out, regItem{Source: "PCA", Path: n})
		}
	}
	st.PCARead = full
	st.PCA = len(out)
	return out
}

// readShellLists extracts file names from open/save dialogs and recent documents.
// Only names are available there, so they can match keywords but cannot be hashed.
func readShellLists() []regItem {
	base := `Software\Microsoft\Windows\CurrentVersion\Explorer\`
	var out []regItem
	scan := func(k registry.Key, label string) {
		names, _ := valueNames(k, 500)
		for _, n := range names {
			if n == "MRUListEx" {
				continue
			}
			b, _, e := k.GetBinaryValue(n)
			if e != nil {
				continue
			}
			for _, v := range utf16Strings(b, 4) {
				if programArtifact(v) {
					out = append(out, regItem{Source: label, Name: v})
				}
			}
		}
	}
	for _, sub := range []string{`ComDlg32\OpenSavePidlMRU`, `ComDlg32\LastVisitedPidlMRU`, `RecentDocs`} {
		root, e := openKey(registry.CURRENT_USER, base+sub, 0)
		if e != nil {
			continue
		}
		label := "Недавние файлы · " + sub[strings.LastIndex(sub, `\`)+1:]
		scan(root, label)
		children, _ := subKeys(root, 300)
		for _, c := range children {
			if c != "*" && !programArtifact("file."+strings.TrimPrefix(c, ".")) {
				continue
			}
			if k, e := openKey(root, c, 0); e == nil {
				scan(k, label)
				k.Close()
			}
		}
		root.Close()
	}
	return out
}

func readInstalled(st *regStats) []regItem {
	type place struct {
		root registry.Key
		flag uint32
	}
	var out []regItem
	for _, p := range []place{{registry.LOCAL_MACHINE, registry.WOW64_64KEY}, {registry.LOCAL_MACHINE, registry.WOW64_32KEY}, {registry.CURRENT_USER, 0}} {
		root, e := openKey(p.root, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, p.flag)
		if e != nil {
			continue
		}
		subs, _ := subKeys(root, 3000)
		for _, n := range subs {
			k, e := openKey(root, n, p.flag)
			if e != nil {
				continue
			}
			where := firstNonEmpty(regString(k, "InstallLocation"), regString(k, "DisplayIcon"))
			out = append(out, regItem{Source: "Установленные программы", Name: regString(k, "DisplayName") + " [" + n + "]", Company: regString(k, "Publisher") + " " + basename(strings.TrimRight(where, "\\/"))})
			k.Close()
		}
		root.Close()
	}
	st.Installed = len(out)
	return out
}

// readSoftware looks at the names of vendor keys, where cheats and their
// loaders keep configuration, licences and window positions.
func (s *Scan) readSoftware() []regItem {
	type place struct {
		root  registry.Key
		path  string
		label string
	}
	var out []regItem
	for _, p := range []place{{registry.CURRENT_USER, `Software`, "HKCU"}, {registry.LOCAL_MACHINE, `SOFTWARE`, "HKLM"}, {registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node`, "HKLM WOW64"}} {
		root, e := openKey(p.root, p.path, 0)
		if e != nil {
			continue
		}
		subs, _ := subKeys(root, 6000)
		for _, n := range subs {
			if _, _, ok := s.keywordHit(n); !ok {
				continue
			}
			it := regItem{Source: "Ключи " + p.label + `\` + p.path, Name: n}
			if k, e := registry.OpenKey(root, n, registry.QUERY_VALUE); e == nil {
				if ki, e := k.Stat(); e == nil {
					it.When = ki.ModTime().UTC()
				}
				k.Close()
			}
			out = append(out, it)
		}
		root.Close()
	}
	return out
}

func readServices(st *regStats) []regDriver {
	root, e := openKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services`, 0)
	if e != nil {
		return nil
	}
	defer root.Close()
	subs, _ := subKeys(root, 6000)
	var out []regDriver
	for _, n := range subs {
		k, e := openKey(root, n, 0)
		if e != nil {
			continue
		}
		typ, ok := regDword(k, "Type")
		if !ok || typ&3 == 0 {
			k.Close()
			continue
		}
		image := regString(k, "ImagePath")
		if strings.Contains(image, "%") {
			if v, e := registry.ExpandString(image); e == nil {
				image = v
			}
		}
		start, _ := regDword(k, "Start")
		d := regDriver{Name: n, Image: image, Type: typ & 3, Start: start}
		if ki, e := k.Stat(); e == nil {
			d.Written = ki.ModTime().UTC()
		}
		out = append(out, d)
		k.Close()
	}
	st.Services = len(out)
	return out
}

// readSettings reports switches that weaken forensic history or driver
// protection, and fills the system age used by regGaps.
func (s *Scan) readSettings(st *regStats) {
	if k, e := openKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, 0); e == nil {
		if v, ok := regDword(k, "InstallDate"); ok && v > 0 {
			st.InstallAge = time.Since(time.Unix(int64(v), 0))
		}
		k.Close()
	}
	if k, e := openKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters`, 0); e == nil {
		if v, ok := regDword(k, "EnablePrefetcher"); ok && v == 0 {
			s.r.Limited = true
			s.add(Evidence{Time: "", Tag: "cleanup", Source: "Реестр · настройки", Title: "Prefetch отключён", Fact: "EnablePrefetcher = 0", Alternative: "Отключают для «оптимизации» и в твик-сборках Windows. Prefetch хранит следы запусков, и без него их меньше.", Kind: "info"})
		}
		k.Close()
	}
	if k, e := openKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\EventLog`, 0); e == nil {
		if v, ok := regDword(k, "Start"); ok && v == 4 {
			s.r.Limited = true
			s.add(Evidence{Time: "", Tag: "cleanup", Source: "Реестр · настройки", Title: "Служба журнала событий отключена", Fact: "EventLog · Start = 4", Alternative: "Редкая настройка. Без службы журналы не пишутся, а проверка по ним невозможна.", Kind: "info"})
		}
		k.Close()
	}
	if k, e := openKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\CI\Config`, 0); e == nil {
		if v, ok := regDword(k, "VulnerableDriverBlocklistEnable"); ok && v == 0 {
			s.add(Evidence{Time: "", Source: "Реестр · настройки", Title: "Список блокировки уязвимых драйверов отключён", Fact: "VulnerableDriverBlocklistEnable = 0", Alternative: "Отключают ради совместимости со старыми драйверами. Это же условие нужно, чтобы загрузить уязвимый драйвер.", Kind: "info"})
		}
		k.Close()
	}
	hv := "· нет данных"
	known := false
	if k, e := openKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity`, 0); e == nil {
		if v, ok := regDword(k, "Enabled"); ok {
			known = true
			hv = "выключена"
			if v == 1 {
				hv = "включена"
			}
		}
		k.Close()
	}
	s.extra("Целостность памяти (HVCI)", "Настройка в реестре · "+hv+". Фактический запуск проверяется отдельно в режиме DMA.", known)
	allRead := true
	listed, flagged := 0, 0
	for _, path := range []string{`SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths`, `SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths`} {
		k, e := openKey(registry.LOCAL_MACHINE, path, 0)
		if e != nil {
			if e != registry.ErrNotExist {
				allRead = false
			}
			continue
		}
		names, full := valueNames(k, 500)
		allRead = allRead && full
		for _, n := range names {
			listed++
			l := strings.ToLower(n)
			_, rule, kw := s.keywordHit(n)
			if kw || userArea(n) || strings.Contains(l, "ragemp") || strings.Contains(l, "gta") || strings.HasSuffix(l, ".exe") || strings.HasSuffix(l, ".dll") {
				flagged++
				fact := "Совпадение категории пути"
				if kw {
					fact += " · " + rule.Name
				}
				s.add(Evidence{Time: "", Source: "Реестр · Defender", Title: "Исключение антивируса для программы или каталога", Fact: fact, Alternative: "Причина создания исключения неизвестна.", Kind: "info"})
			}
		}
		k.Close()
	}
	s.counted("Исключения Defender", fmt.Sprintf("Записей %d · выделено %d. Учитываются доступные локальные исключения и политики.", listed, flagged), listed, allRead)
}

// registryTraces gathers installed software, vendor keys and driver services and,
// when history is set, also launch histories and protection settings. The DMA
// mode uses only the first group: it has no need for the user's launch history.
func (s *Scan) registryTraces(history bool, progress int) {
	s.step("Реестр: программы, службы и конфигурации", progress)
	var st regStats
	var items []regItem
	if history {
		dev := deviceMap()
		items = append(items, readMUI(&st)...)
		ua := readUserAssist(&st)
		if s.deepGame() && st.UARead {
			s.indexAssist(ua, userFolderMap(), true)
		}
		items = append(items, ua...)
		items = append(items, readBAM(&st, dev)...)
		items = append(items, readLayers(&st)...)
		items = append(items, readPCA(&st)...)
		items = append(items, readShellLists()...)
		s.readSettings(&st)
	}
	items = append(items, readInstalled(&st)...)
	items = append(items, s.readSoftware()...)
	s.regTraces(items)
	windir, _ := windows.GetWindowsDirectory()
	s.driverTraces(readServices(&st), windir)
	if !history {
		return
	}
	s.regGaps(st)
	s.counted("PCA · реестр", "Список путей совместимости. При отказе или превышении лимита вывод о пустоте исключён.", st.PCA, st.PCARead)
	s.counted("UserAssist", "История оболочки текущего пользователя", st.UserAssist, st.UARead)
	s.counted("BAM / DAM", "Доступность истории текущего пользователя", st.BAM, st.BAMReadable)
	s.counted("MUICache", "Имена ранее встречавшихся программ", st.MUI, st.MUIRead)
	bam := fmt.Sprint(st.BAM)
	if !st.BAMReadable {
		bam = "нет доступа"
	}
	s.extra("Реестр: хранилища", fmt.Sprintf("MUICache %d · UserAssist %d · BAM/DAM %s · Layers %d · PCA %d · программ %d · служб-драйверов %d", st.MUI, st.UserAssist, bam, st.Layers, st.PCA, st.Installed, st.Services), st.MUI+st.UserAssist+st.PCA > 0)
}

func fixedPath(p string) bool { return drivePath(p) && localDisk(p) }
