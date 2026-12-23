package main

import (
	"context"
	_ "embed"

	"encoding/json"
	"fmt"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

//go:embed collectors/pci.ps1
var pciScript string

//go:embed collectors/events.ps1
var eventScript string

//go:embed collectors/drivers.ps1
var driverScript string

func (s *Scan) readDrivers() {
	var t Trace
	if power(s.ctx, driverScript, "", s.req.Days, &t) != nil {
		s.availability("Загрузка драйверов · Sysmon 6", "Не удалось прочитать журнал загрузки драйверов.", unavailable)
		return
	}
	s.driverLog = &t
}

//go:embed collectors/defender.ps1
var defenderScript string

func power(ctx context.Context, script, log string, days int, dest any) error {
	return scriptInput(ctx, script, log, days, dest, "")
}
func scriptInput(ctx context.Context, script, log string, days int, dest any, input string) error {
	sys, e := windows.GetSystemDirectory()
	if e != nil {
		return e
	}
	budget := 45 * time.Second
	if script == eventScript || script == startsScript || script == pciScript {
		budget = 75 * time.Second
	}
	sub, stop := context.WithTimeout(ctx, budget)
	defer stop()
	cmd := exec.CommandContext(sub, filepath.Join(sys, "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
		"$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); "+script)
	cmd.Dir = sys
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.Env = append(os.Environ(), "NOVA_SOURCE="+log, fmt.Sprintf("NOVA_DAYS=%d", days), "PSModulePath="+filepath.Join(sys, "WindowsPowerShell", "v1.0", "Modules"))
	// Don't buffer arbitrary output from a damaged provider or its error stream.
	var out boundedOutput
	cmd.Stdout = &out
	cmd.WaitDelay = 2 * time.Second
	e = cmd.Run()
	if e != nil {
		return e
	}
	if out.overflow {
		return errInput
	}
	return json.Unmarshal(out.data, dest)
}
func (s *Scan) dma() {
	s.firmware()
	s.platformDMA()
	s.registryTraces(false, 11)
	s.step("Чтение свойств контроллеров PCI", 14)
	var result pciSnapshot
	if power(s.ctx, pciScript, "", 0, &result) != nil {
		s.source("Windows PnP", "Не получены свойства PCI. Проверьте доступность PowerShell и PnpDevice.", false)
		return
	}
	s.step("Сопоставление профилей оборудования", 77)
	if result.Fallback {
		s.extra("Резервная проверка PCI", "Получен список Win32_PnPEntity. Свойства PnP, расположение и прошивки могут отсутствовать.", false)
	}
	s.r.Board = result.Board
	groups := map[string]string{}
	for i := range result.List {
		v := &result.List[i]
		if v.Group != "" {
			if groups[v.Group] == "" {
				groups[v.Group] = fmt.Sprintf("PCI-%02d", len(groups)+1)
			}
			v.Group = groups[v.Group]
		}
	}
	s.hardware(result.List)
	s.guard(result)
	s.pciHistory(result)
	installs, tools := s.installHistory()
	s.hardwareContext(result, installs, tools)
	if s.ctx.Err() == nil {
		s.collect("История драйверов", s.readDrivers)
	}
	msg := "Windows не сообщила о доступности защиты DMA"
	if result.Dma == nil {
		msg = "Win32_DeviceGuard недоступен"
	} else if *result.Dma {
		msg = "Windows сообщает о доступности защиты DMA"
	}
	s.extra("Возможности платформы", msg+". Это не аттестация и не признак нарушения.", result.Dma != nil)
}
func (s *Scan) events() {
	for i, log := range []string{"Microsoft-Windows-Sysmon/Operational", "System", "Security"} {
		if s.ctx.Err() != nil {
			return
		}
		s.step("Журнал Windows · "+log, 56+10*i)
		var t Trace
		if power(s.ctx, eventScript, log, s.req.Days, &t) != nil {
			if i == 0 && s.req.After {
				s.availability("История игры · Sysmon", "Sysmon недоступен. Остальные журналы проверяются отдельно. Без Sysmon нельзя подтвердить историческую загрузку по его событиям.", unavailable)
				continue
			}
			s.extra(log, "Журнал не установлен, пуст или не получен с текущими правами", false)
			continue
		}
		detail := fmt.Sprintf("Записей в выборке %d · начало журнала %s", len(t.Events), t.Oldest)
		if t.Cut {
			detail += " · достигнут предел выборки"
		}
		if t.Recovered > 0 {
			detail += fmt.Sprintf(" · дополнительно по запускам игры %d", t.Recovered)
		}
		if t.RetryError {
			detail += " · уточняющая выборка неполная"
			t.Cut = true
		}
		if t.Missing || t.Oldest == "" {
			detail += " · журнал не охватывает весь период"
		}
		state := checked
		if t.Cut || t.Missing || t.Oldest == "" {
			state = partial
		} else if len(t.Events) == 0 {
			state = empty
		}
		s.availability(log, detail, state)
		if i == 0 {
			if s.req.Deep {
				s.traces(t.Events)
			}
			s.analyze(t)
			s.targetEvents = t.Events
			s.regTraceCut = t.Cut || t.RetryError
			starts, deletes, loads := 0, 0, 0
			for _, e := range t.Events {
				switch e.ID {
				case 1:
					if !e.OtherUser && validHash(e.Hash) {
						starts++
					}
				case 23, 26:
					if validHash(e.Hash) {
						deletes++
					}
				case 7:
					if gameImage(e.Image) && validHash(e.Hash) {
						loads++
					}
				}
			}
			s.dependent("История удалений Sysmon", fmt.Sprintf("С SHA-256 · запуски %d, модули игры %d, удаления %d. Без записей 23 или 26 удаление подтвердить нельзя.", starts, loads, deletes), deletes > 0 && (starts+loads) > 0)
			if s.req.After {
				reason := fmt.Sprintf("Записей Sysmon 7 с SHA-256 для игры · %d", loads)
				if loads == 0 {
					reason += ". Без них нельзя восстановить список загруженных модулей."
				} else if t.Cut || t.Missing || t.Oldest == "" {
					reason += ". Журнал охватывает только часть периода."
				}
				s.source("История загрузки модулей игры", reason, loads > 0 && state == checked)
				if loads > 0 && state != checked {
					s.r.Sources[len(s.r.Sources)-1].State = partial
				}
			} else {
				s.dependent("Хеши загрузки модулей", "Сопоставление требует событий Sysmon 7 с SHA-256.", loads > 0)
			}
		} else {
			s.clears(t.Events)
		}
	}
}
func localDisk(p string) bool {
	if len(p) < 3 || p[1] != ':' || !filepath.IsAbs(p) {
		return false
	}
	root, e := windows.UTF16PtrFromString(p[:3])
	return e == nil && windows.GetDriveType(root) == windows.DRIVE_FIXED
}
func processes() (map[uint32]string, error) {
	snap, e := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if e != nil {
		return nil, e
	}
	defer windows.CloseHandle(snap)
	var p windows.ProcessEntry32
	p.Size = uint32(unsafe.Sizeof(p))
	out := map[uint32]string{}
	for e = windows.Process32First(snap, &p); e == nil; e = windows.Process32Next(snap, &p) {
		out[p.ProcessID] = windows.UTF16ToString(p.ExeFile[:])
	}
	if e != windows.ERROR_NO_MORE_FILES {
		return out, e
	}
	return out, nil
}
func imageName(h windows.Handle) string {
	p := make([]uint16, 32768)
	n := uint32(len(p))
	if windows.QueryFullProcessImageName(h, 0, &p[0], &n) != nil {
		return ""
	}
	return windows.UTF16ToString(p[:n])
}

//go:embed collectors/starts.ps1
var startsScript string

func (s *Scan) securityStarts() {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	var t struct {
		Trace
		ExitCut, ExitUnavailable bool
	}
	if err != nil || power(s.ctx, startsScript, u.User.Sid.String(), s.req.Days, &t) != nil {
		s.extra("Security 4688 и 4689", "Не удалось прочитать журнал запусков и выходов. Политики аудита не изменялись.", false)
		return
	}
	for _, v := range t.Events {
		if v.ID == 4688 {
			s.starts = append(s.starts, launchRecord{parseTime(v.When), v.Image, "Security 4688", "", v.Record})
		}
	}
	s.r.Stats.Events += int64(len(t.Events))
	starts, stops := 0, 0
	for _, v := range t.Events {
		if v.ID == 4688 {
			starts++
		} else if v.ID == 4689 {
			stops++
		}
	}
	s.windows = auditedWindows(t.Events, time.Now())
	if len(s.windows) > 100 {
		s.windows = s.windows[len(s.windows)-100:]
		t.ExitCut = true
	}
	s.counted("Security 4688", fmt.Sprintf("Записей текущей учётной записи %d. Лимит 6000.", starts), starts, !t.Cut)
	if t.ExitUnavailable {
		s.availability("Security 4689", "Не удалось получить события выхода.", unavailable)
	} else {
		s.counted("Security 4689", fmt.Sprintf("Выходы из игры %d · восстановлено сеансов %d. Без пары выход не предполагается.", stops, len(s.windows)), stops, !t.ExitCut && !t.Cut)
	}
}
func hToken(h windows.Handle) (*windows.Tokenuser, error) {
	var tok windows.Token
	if e := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); e != nil {
		return nil, e
	}
	defer tok.Close()
	return tok.GetTokenUser()
}
func sameOwner(h windows.Handle) bool {
	u, e := windows.GetCurrentProcessToken().GetTokenUser()
	owner, err := hToken(h)
	return e == nil && err == nil && u.User.Sid.Equals(owner.User.Sid)
}
func processStart(h windows.Handle) time.Time {
	var c, e, k, u windows.Filetime
	if windows.GetProcessTimes(h, &c, &e, &k, &u) != nil {
		return time.Time{}
	}
	return time.Unix(0, c.Nanoseconds()).UTC()
}
func (s *Scan) active() {
	pp, e := processes()
	u, userErr := windows.GetCurrentProcessToken().GetTokenUser()
	count, bad := 0, 0
	seen := map[string]bool{}
	for pid, name := range pp {
		if s.ctx.Err() != nil {
			return
		}
		if pid <= 4 || pid == uint32(os.Getpid()) {
			continue
		}
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
		if err != nil {
			// A Toolhelp name is still available, even if Windows protects the path.
			// Keep the access failure and do not infer ownership or a file hash.
			if _, specific := s.product(name); specific {
				s.nameSignal(name, "", "", "", "Windows · имя процесса без доступа к файлу")
			}
			bad++
			continue
		}
		p := imageName(h)
		at := processStart(h)
		tok, err2 := hToken(h)
		if userErr != nil || err2 != nil || !u.User.Sid.Equals(tok.User.Sid) {
			windows.CloseHandle(h)
			continue
		}
		if !at.IsZero() {
			s.starts = append(s.starts, launchRecord{at, p, "Windows", "", 0})
			if key, _, ok := s.keywordHit(basename(p)); ok {
				s.add(Evidence{Time: stamp(at), Source: "Windows · процессы", Title: "В имени работающей программы найдено слово", Fact: basename(p) + " · " + key, Alternative: "Совпадение имени программы. Отношение к игре не установлено.", Kind: "info"})
			}
		}
		windows.CloseHandle(h)
		if !localDisk(p) {
			bad++
			continue
		}
		if seen[lowerPath(p)] {
			continue
		}
		seen[lowerPath(p)] = true
		if _, ok := s.file(p, "Путь запущенного процесса"); ok {
			count++
		} else {
			bad++
		}
	}
	s.counted("Связанные образы процессов", fmt.Sprintf("Путей проверено %d · недоступно %d", count, bad), count, e == nil && bad == 0)
}
func (s *Scan) inspect(pid uint32) (int, int, bool) {
	h, e := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if e != nil {
		return 0, 0, false
	}
	defer windows.CloseHandle(h)
	if !gameImage(imageName(h)) || !sameOwner(h) {
		return 0, 0, false
	}
	if t := processStart(h); t.After(s.liveStart) {
		s.liveStart = t
		s.liveName = imageName(h)
		s.livePID = strconv.FormatUint(uint64(pid), 10)
	}
	var mbi windows.MemoryBasicInformation
	count, miss := 0, 0
	bases := map[uintptr]bool{}
	for a := uintptr(0); a < 0x7fffffff0000; {
		if s.ctx.Err() != nil {
			return count, miss, false
		}
		e := windows.VirtualQueryEx(h, a, &mbi, unsafe.Sizeof(mbi))
		if e != nil || mbi.BaseAddress+mbi.RegionSize <= a {
			return count, miss, false
		}
		a = mbi.BaseAddress + mbi.RegionSize
		if mbi.State != windows.MEM_COMMIT || mbi.Type != 0x20000 || mbi.Protect&0xf0 == 0 || mbi.Protect&windows.PAGE_GUARD != 0 {
			continue
		}
		base := mbi.AllocationBase
		if bases[base] {
			continue
		}
		bases[base] = true
		count++
		if count > 4096 {
			return count, miss, false
		}
		var header [4096]byte
		var n uintptr
		if windows.ReadProcessMemory(h, base, &header[0], uintptr(len(header)), &n) != nil {
			miss++
			continue
		}
		if validPE(header[:n]) {
			if s.private == nil {
				s.private = map[string][]time.Time{}
			}
			key := fmt.Sprint(pid)
			times := s.private[key]
			if len(times) == 0 || time.Since(times[len(times)-1]) > time.Second {
				s.private[key] = append(times, time.Now())
			}
			s.add(Evidence{Time: "", Source: fmt.Sprintf("VirtualQueryEx · PID %d", pid), Title: "PE в исполняемой частной памяти", Fact: fmt.Sprintf("База 0x%X · защита 0x%X · заголовок SHA-256 %s", base, mbi.Protect, headerDigest(header[:n])), Alternative: "Возможны упаковщик, защита игры или легитимный загрузчик. Нужна проверка модуля.", Kind: "info"})
		}
	}
	return count, miss, miss == 0
}
func (s *Scan) modules(pid uint32, observed map[string]string) (int, bool) {
	var snap windows.Handle
	var e error
	for attempt := 0; attempt < 4; attempt++ {
		snap, e = windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPMODULE|windows.TH32CS_SNAPMODULE32, pid)
		if e != windows.ERROR_BAD_LENGTH || attempt == 3 || s.ctx.Err() != nil {
			break
		}
		s.r.Stats.Retried++
		select {
		case <-s.ctx.Done():
			return 0, false
		case <-time.After(time.Duration(15<<attempt) * time.Millisecond):
		}
	}
	if e != nil {
		return 0, false
	}
	defer windows.CloseHandle(snap)
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		return 0, false
	}
	defer windows.CloseHandle(h)
	if !gameImage(imageName(h)) || !sameOwner(h) {
		return 0, false
	}
	frame := map[string]string{}
	created := processStart(h)
	var m windows.ModuleEntry32
	m.Size = uint32(unsafe.Sizeof(m))
	ok := true
	n := 0
	for e = windows.Module32First(snap, &m); e == nil; e = windows.Module32Next(snap, &m) {
		if s.ctx.Err() != nil {
			return n, false
		}
		path := windows.UTF16ToString(m.ExePath[:])
		if !localDisk(path) {
			ok = false
			continue
		}
		if hash, good := s.file(path, "Путь модуля игры"); good {
			if prior := observed[path]; prior != "" && prior != hash {
				s.add(Evidence{Time: "", Source: "Снимки модулей", Title: "Изменился файл модуля", Fact: filepath.Base(path) + " · " + prior + " → " + hash, Alternative: "Проверьте обновления клиента и модификаций.", Kind: "info"})
			}
			if observed[path] != hash || isGame(path) {
				s.integrity(h, m.ModBaseAddr, path, hash)
			}
			observed[path] = hash
			frame[lowerPath(path)] = hash
			s.remember(path, hash)
			n++
		} else {
			ok = false
		}
	}
	s.checkManifest(imageName(h), frame, now(), "Снимок игры")
	complete := ok && n > 0 && e == windows.ERROR_NO_MORE_FILES
	if !created.IsZero() {
		s.compareFrames(fmt.Sprintf("PID %d · %s", pid, created.Format(time.RFC3339Nano)), time.Now().UTC().Format(time.RFC3339Nano), frame, complete)
	}
	return n, complete
}
func (s *Scan) cheats() {
	if s.deepGame() {
		s.beginRegistry(countHistory())
		s.collect("Состав реестра · начало", func() { s.beforeIndex = s.registryIndex() })
	}
	l := liveAudit{observed: map[string]string{}}
	probe := func(p int) {
		if !s.req.Memory || s.ctx.Err() != nil {
			return
		}
		s.step("Автоопределение игры · память и модули", p)
		pp, e := processes()
		l.probe(s, pp, e, func(pid uint32) (int, int, int, bool) {
			c, b, ok := s.inspect(pid)
			m, done := s.modules(pid, l.observed)
			if !done && m == 0 && s.ctx.Err() == nil {
				s.r.Stats.Retried++
				time.Sleep(120 * time.Millisecond)
				m, done = s.modules(pid, l.observed)
			}
			return c, b, m, ok && done
		})
	}
	probe(6)
	if s.ctx.Err() != nil {
		return
	}
	s.dependent("Каталог SHA-256", fmt.Sprintf("Файлы %d · код %d · сборки игры %d · доверенные образы %d. Без эталонов доступны эвристики.", len(s.rules.Files), len(s.rules.Code), len(s.rules.Games), len(s.rules.Trusted)), len(s.rules.Files)+len(s.rules.Games)+len(s.rules.Code)+len(s.rules.Tools)+len(s.rules.Trusted) > 0)

	s.step("Сверка прежних снимков", 9)
	s.recall()
	if s.req.Deep && s.ctx.Err() == nil {
		s.step("Образы запущенных процессов", 12)
		s.active()
		s.collect("Реестр", func() { s.registryTraces(true, 16) })
		s.step("Следы запусков Windows", 20)
		s.collect("История запусков", s.historyStores)
		s.collect("PCA · журнал", s.readLaunchLog)
		s.step("Поиск образов PE в загрузках", 24)
		root, e := windows.KnownFolderPath(windows.FOLDERID_Downloads, 0)
		if e == nil && localDisk(root) {
			s.deepFolder(root)
		} else {
			s.extra("Загрузки", "Каталог недоступен или сетевой", false)
		}
	}
	if s.ctx.Err() != nil {
		return
	}
	if s.req.Analyze || s.req.Archives {
		s.step("Проверка выбранных программ и архивов", 32)
		root, e := windows.KnownFolderPath(windows.FOLDERID_Downloads, 0)
		if e != nil || !localDisk(root) {
			root = ""
		}
		s.inspectLocal(root, s.archive, originalName)
	}

	probe(35)
	if s.req.Drives && s.ctx.Err() == nil {
		s.collect("Локальные диски", func() { s.scanDisks(l.observed) })
	}
	if s.req.Journal && s.ctx.Err() == nil {
		s.step("Сопоставление переименований NTFS", 50)
		s.collect("Журнал NTFS", s.readJournal)
	}
	probe(52)
	if s.ctx.Err() != nil {
		return
	}
	l.finalize(s)
	observed := l.observed
	for p, h := range observed {
		if _, e := os.Stat(p); os.IsNotExist(e) {
			s.add(Evidence{Time: "", Source: "Снимок сеанса + файловая система", Title: "Файл модуля больше не доступен", Fact: filepath.Base(p) + " · ранее SHA-256 " + h, Alternative: "Перемещение, временный модуль, обновление или карантин.", Kind: "info"})
		}
	}

	if len(observed) > 0 {
		s.signModules(observed)
	}
	s.collect("События Windows", s.events)
	if s.ctx.Err() != nil {
		return
	}
	s.step("Журнал Microsoft Defender", 80)
	var d Trace
	if power(s.ctx, defenderScript, "", s.req.Days, &d) == nil {
		s.defender(d.Events)
		if d.Cut {
			s.omitPartial("alert")
		}
		s.defenderLinks(d.Events)
		s.r.Stats.Events += int64(len(d.Events))
		s.counted("Microsoft Defender", fmt.Sprintf("Событий выбранных категорий %d", len(d.Events)), len(d.Events), !d.Cut)
	} else {
		s.extra("Microsoft Defender", "Журнал обнаружений недоступен", false)
	}
	if s.req.Deep && s.ctx.Err() == nil {

		s.step("Запуски текущего пользователя", 85)
		s.collect("История драйверов", s.readDrivers)
		s.collect("Security 4688", s.securityStarts)
		s.collect("Security 4660", s.auditedHistory)
		s.collect("WER", s.moreHistory)
		s.collect("События реестра", s.collectRegEvents)
		s.endRegistry(countHistory())
		s.collect("Состав реестра · конец", func() { s.compareIndex(s.beforeIndex, s.registryIndex()) })
	}
	if s.ctx.Err() != nil {
		return
	}
	s.fileLinks()
	s.timeline()
	s.sessionCoverage(Trace{Events: s.targetEvents})
}
func (s *Scan) integrity(h windows.Handle, base uintptr, path, hash string) {
	var mapped, disk [4096]byte
	var n uintptr
	if windows.ReadProcessMemory(h, base, &mapped[0], 4096, &n) != nil {
		return
	}
	f, e := os.Open(path)
	if e != nil {
		return
	}
	defer f.Close()
	size, e := f.Read(disk[:])
	if e != nil {
		return
	}
	a, b := imageID(mapped[:n]), imageID(disk[:size])
	if a == "" || b == "" {
		return
	}
	s.r.Stats.Headers++
	if a != b {
		k := "info"
		if isGame(path) && s.trusted(hash) {
			k = "review"
		}
		s.add(Evidence{Time: "", Source: "Заголовок PE · память и диск", Title: "Различия в структуре образа", Fact: filepath.Base(path) + " · память " + a + " · диск " + b + " · файл " + hash, Alternative: "Файл мог быть обновлён после запуска. Сверьте сборку повторно.", Kind: k})
	}
}
func (s *Scan) signModules(observed map[string]string) {
	if s.ctx.Err() != nil {
		return
	}
	s.step("Подписи игровых модулей", 54)
	sys, _ := windows.GetWindowsDirectory()
	paths := []string{}
	for p := range observed {
		if sys != "" && strings.HasPrefix(strings.ToLower(p), strings.ToLower(sys)+"\\") {
			continue
		}
		paths = append(paths, p)
	}
	sort.Slice(paths, func(i, j int) bool {
		a, b := isGame(paths[i]), isGame(paths[j])
		if a != b {
			return a
		}
		return paths[i] < paths[j]
	})
	all := len(paths)
	if all > 160 {
		paths = paths[:160]
	}
	for _, p := range paths {
		if s.ctx.Err() != nil {
			return
		}
		status := offlineSignature(p)
		// During a long volume walk the file may have been replaced.
		old := s.meta[p]
		current, err := os.Lstat(p)
		if err != nil || old == nil || !os.SameFile(old, current) || current.Size() != old.Size() || !current.ModTime().Equal(old.ModTime()) || observed[p] != s.files[p] {
			continue
		}
		key := strings.ToLower(p) + "|" + observed[p]
		pos, ok := s.moduleIndex[key]
		if !ok {
			continue
		}
		m := &s.r.Modules[pos]
		m.Signature = status
		if status != "Unavailable" {
			s.r.Stats.Signatures++
		}
		if status == "HashMismatch" {
			s.add(Evidence{Time: "", Source: "Authenticode · путь модуля", Title: "Нарушена целостность подписанного файла", Fact: m.Name + " · SHA-256 " + m.Hash, Alternative: "Возможны повреждение файла или обновление. Проверьте источник.", Kind: "review"})
		}
	}
	s.counted("Подписи вне каталога Windows", fmt.Sprintf("Статус получен для %d из %d. Отсутствие подписи не доказывает нарушение.", s.r.Stats.Signatures, all), int(s.r.Stats.Signatures), int(s.r.Stats.Signatures) == all)
}

// Correlate PCA presence with independently logged access to a game and
// disappearance from the recorded location. Do not retain unrelated paths.
func (s *Scan) traces(events []Event) {
	k, e := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store`, registry.QUERY_VALUE)
	if e != nil {
		s.extra("Контекст PCA", "Хранилище совместимости недоступно", false)
		return
	}
	defer k.Close()
	names, full := valueNames(k, 5000)
	idx := map[string]bool{}
	for _, p := range names {
		idx[strings.ToLower(p)] = true
	}
	reviewed := 0
	seen := map[string]bool{}
	for _, v := range events {
		if s.ctx.Err() != nil {
			return
		}
		if (v.ID != 8 && v.ID != 10) || !isGame(v.Target) || !idx[strings.ToLower(v.Image)] || seen[v.Image] || !localDisk(v.Image) {
			continue
		}
		mask, _ := strconv.ParseUint(v.Access, 0, 32)
		if v.ID == 10 && mask&0x38 == 0 {
			continue
		}
		seen[v.Image] = true
		reviewed++
		if _, err := os.Stat(v.Image); os.IsNotExist(err) {
			if s.activeSources == nil {
				s.activeSources = map[string]bool{}
			}
			s.activeSources[strings.ToLower(v.Image)] = true
			s.add(Evidence{Facts: []observation{obs("Проверка пути", "filesystem", "path-missing", filepath.Base(v.Image), now())}, Time: v.When, Source: fmt.Sprintf("Sysmon %d · №%d + PCA + диск", v.ID, v.Record), Title: "Нет файла процесса, обращавшегося к игре", Fact: filepath.Base(v.Image) + " · источник " + v.Guid + " · цель " + v.TargetGuid + " · отсутствие проверено " + now(), Alternative: "Возможны перенос, обновление оверлея и удаление программы. PCA не устанавливает причину или время исчезновения.", Kind: "info"})
		}
	}
	s.counted("Контекст PCA", fmt.Sprintf("Связанных с игрой путей %d · сопоставлены с реестром и диском", reviewed), reviewed, full)
}

// CONFLICT: online chain retrieval can disclose a lookup. Use only cached data.
func offlineSignature(path string) string {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil || !fixedPath(path) {
		return "Unavailable"
	}
	f := windows.WinTrustFileInfo{FilePath: p}
	f.Size = uint32(unsafe.Sizeof(f))
	d := windows.WinTrustData{UIChoice: windows.WTD_UI_NONE, UnionChoice: windows.WTD_CHOICE_FILE, FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&f), ProvFlags: windows.WTD_CACHE_ONLY_URL_RETRIEVAL | windows.WTD_REVOCATION_CHECK_NONE}
	d.Size = uint32(unsafe.Sizeof(d))
	switch windows.WinVerifyTrustEx(0, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &d) {
	case nil:
		return "Valid"
	case syscall.Errno(windows.TRUST_E_BAD_DIGEST):
		return "HashMismatch"
	case syscall.Errno(windows.TRUST_E_NOSIGNATURE):
		return "NotSigned"
	}
	return "Unavailable"
}
