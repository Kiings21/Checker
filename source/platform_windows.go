package main

import (
	"context"
	_ "embed"
	"encoding/base64"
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

//go:embed collectors/signatures.ps1
var sigScript string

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
	sub, stop := context.WithTimeout(ctx, 100*time.Second)
	defer stop()
	cmd := exec.CommandContext(sub, filepath.Join(sys, "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
		"$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); "+script)
	cmd.Dir = sys
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.Env = append(os.Environ(), "NOVA_SOURCE="+log, fmt.Sprintf("NOVA_DAYS=%d", days), "PSModulePath="+filepath.Join(sys, "WindowsPowerShell", "v1.0", "Modules"))
	b, e := cmd.Output()
	if e != nil {
		return e
	}
	return json.Unmarshal(b, dest)
}
func (s *Scan) dma() {
	s.firmware()
	s.platformDMA()
	s.registryTraces(false, 11)
	s.step("Чтение свойств контроллеров PCI", 14)
	var result struct {
		Board string
		List  []Device
		Dma   *bool
	}
	if power(s.ctx, pciScript, "", 0, &result) != nil {
		s.source("Windows PnP", "Не получены свойства PCI. Проверьте доступность PowerShell и PnpDevice.", false)
		return
	}
	s.step("Сопоставление профилей оборудования", 77)
	s.r.Board = result.Board
	s.hardware(result.List)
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
				s.source("История игры", "Нет доступа к Sysmon. Повторите проверку во время игры.", false)
			}
			s.extra(log, "Журнал не установлен, пуст или не получен с текущими правами", false)
			continue
		}
		s.extra(log, fmt.Sprintf("Записей в выборке %d · начало журнала %s", len(t.Events), t.Oldest), !t.Missing && !t.Cut && t.Oldest != "")
		if i == 0 {
			s.traces(t.Events)
			s.analyze(t)
			s.targetEvents = t.Events
			if s.req.After {
				loaded := false
				for _, v := range t.Events {
					if v.ID == 7 && isGame(v.Image) && v.Hash != "" {
						loaded = true
						break
					}
				}
				s.source("История загрузки модулей игры", "Нужны события Sysmon 7 с хешами за весь выбранный период. Проверьте конфигурацию и срок хранения.", loaded && !t.Cut && !t.Missing)
			}
			hashGame := false
			for _, v := range t.Events {
				if v.ID == 7 && isGame(v.Image) && v.Hash != "" {
					hashGame = true
					break
				}
			}
			s.extra("Хеши загрузки модулей", "Требуются события Sysmon 7 с SHA-256 в выбранном интервале", hashGame)
		} else {
			s.clears(t.Events)
		}
	}
}
func (s *Scan) registry() {
	k, e := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store`, registry.QUERY_VALUE)
	if e != nil {
		s.extra("Реестр PCA", "Нет данных помощника совместимости", false)
		return
	}
	defer k.Close()
	paths, full := valueNames(k, 5000)
	n := 0
	skips := 0
	for _, p := range paths {
		if s.ctx.Err() != nil {
			return
		}
		if !localDisk(p) || !strings.EqualFold(filepath.Ext(p), ".exe") {
			continue
		}
		if _, ok := s.file(p, "Реестр PCA · текущий файл"); ok {
			n++
		} else {
			skips++
		}
	}
	s.extra("Реестр PCA", fmt.Sprintf("Сопоставлено %d файлов · недоступно %d. Запись PCA не доказывает запуск.", n, skips), full && skips == 0)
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
	var t Trace
	if err != nil || power(s.ctx, startsScript, u.User.Sid.String(), s.req.Days, &t) != nil {
		s.extra("Security 4688", "Нет доступа или нет событий запуска. Политики аудита не изменялись.", false)
		return
	}
	for _, v := range t.Events {
		if v.ID == 4688 {
			s.starts = append(s.starts, launchRecord{parseTime(v.When), v.Image, "Security 4688", "", v.Record})
		}
	}
	s.r.Stats.Events += int64(len(t.Events))
	s.extra("Security 4688", fmt.Sprintf("Записи текущей учётной записи · %d. Лимит выборки 6000.", len(t.Events)), len(t.Events) > 0 && !t.Cut)
}
func hToken(h windows.Handle) (*windows.Tokenuser, error) {
	var tok windows.Token
	if e := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); e != nil {
		return nil, e
	}
	defer tok.Close()
	return tok.GetTokenUser()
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
	for pid := range pp {
		if s.ctx.Err() != nil {
			return
		}
		if pid <= 4 || pid == uint32(os.Getpid()) {
			continue
		}
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
		if err != nil {
			bad++
			continue
		}
		p := imageName(h)
		at := processStart(h)
		tok, err2 := hToken(h)
		if !at.IsZero() && userErr == nil && err2 == nil && u.User.Sid.Equals(tok.User.Sid) {
			s.starts = append(s.starts, launchRecord{at, p, "Windows", "", 0})
			if key, _, ok := s.keywordHit(basename(p)); ok {
				s.add(Evidence{stamp(at), "Windows · процессы", "В имени работающей программы найдено слово", basename(p) + " · " + key, "Совпадение имени программы. Отношение к игре не установлено.", "info"})
			}
		}
		windows.CloseHandle(h)
		if !localDisk(p) {
			bad++
			continue
		}
		if _, ok := s.file(p, "Путь запущенного процесса"); ok {
			count++
		} else {
			bad++
		}
	}
	s.extra("Связанные образы процессов", fmt.Sprintf("Путей проверено %d · недоступно %d", count, bad), e == nil && bad == 0 && count > 0)
}
func (s *Scan) inspect(pid uint32) (int, int, bool) {
	h, e := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if e != nil {
		return 0, 0, false
	}
	defer windows.CloseHandle(h)
	if !isGame(imageName(h)) {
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
			s.add(Evidence{"", fmt.Sprintf("VirtualQueryEx · PID %d", pid), "PE в исполняемой частной памяти", fmt.Sprintf("База 0x%X · защита 0x%X · заголовок SHA-256 %s", base, mbi.Protect, headerDigest(header[:n])), "Возможны упаковщик, защита игры или легитимный загрузчик. Нужна проверка модуля.", "info"})
		}
	}
	return count, miss, miss == 0
}
func (s *Scan) modules(pid uint32, observed map[string]string) (int, bool) {
	snap, e := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPMODULE|windows.TH32CS_SNAPMODULE32, pid)
	if e != nil {
		return 0, false
	}
	defer windows.CloseHandle(snap)
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		return 0, false
	}
	defer windows.CloseHandle(h)
	if !isGame(imageName(h)) {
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
				s.add(Evidence{"", "Снимки модулей", "Изменился файл модуля", filepath.Base(path) + " · " + prior + " → " + hash, "Проверьте обновления клиента и модификаций.", "info"})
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
		s.compareFrames(fmt.Sprintf("PID %d · %s", pid, created.Format(time.RFC3339Nano)), now(), frame, complete)
	}
	return n, complete
}
func (s *Scan) live() {
	samples, count, missing, mods := 0, 0, 0, 0
	good := true
	gameSeen := false
	observed := map[string]string{}
	start := time.Now()
	for {
		pp, e := processes()
		found := false
		if e != nil {
			good = false
		}
		for pid, n := range pp {
			if !isGame(n) {
				continue
			}
			if !strings.EqualFold(n, "gta5.exe") && strings.EqualFold(n, "ragemp.exe") {
				continue
			}
			found = true
			gameSeen = true
			c, b, ok := s.inspect(pid)
			count += c
			missing += b
			m, done := s.modules(pid, observed)
			if !done && m == 0 && s.ctx.Err() == nil {
				s.r.Stats.Retried++
				time.Sleep(120 * time.Millisecond)
				m, done = s.modules(pid, observed)
			}
			mods += m
			good = good && ok && done
		}
		if !found {
			if samples == 0 {
				good = false
			}
			break
		}
		samples++
		if !s.req.Watch || s.ctx.Err() != nil {
			break
		}
		s.step(fmt.Sprintf("Наблюдение · снимков %d · интервал 10 с", samples), min(44, 12+int(time.Since(start).Seconds()/60)))
		if time.Since(start) > 2*time.Hour {
			good = false
			break
		}
		select {
		case <-s.ctx.Done():
			good = false
		case <-time.After(10 * time.Second):
		case <-s.stopWatch:
		}
		if s.ctx.Err() != nil {
			break
		}
		select {
		case <-s.stopWatch:
			goto finished
		default:
		}
	}
finished:
	for p, h := range observed {
		if _, e := os.Stat(p); os.IsNotExist(e) {
			s.add(Evidence{"", "Снимок сеанса + файловая система", "Файл модуля больше не доступен", filepath.Base(p) + " · ранее SHA-256 " + h, "Перемещение, временный модуль, обновление или карантин.", "info"})
		}
	}
	s.r.Stats.Regions = int64(count)
	s.r.Stats.Snapshots = int64(samples)
	if !gameSeen {
		s.source("Игровой процесс", "Запустите GTA V Legacy или выберите «После игры». Один лаунчер не считается игрой.", false)
		return
	}
	s.signModules(observed)
	s.source("Память и модули игры", fmt.Sprintf("Снимков %d · частных исполняемых областей %d · пропусков чтения %d · модулей с повторами %d", samples, count, missing, mods), good && samples > 0)
}
func (s *Scan) cheats() {
	if !s.req.After {
		s.step("Карта памяти и модули GTA V / RAGE MP", 8)
		s.live()
	}
	if s.ctx.Err() != nil {
		return
	}
	s.extra("Каталог SHA-256", fmt.Sprintf("Файлы %d · код %d · сборки игры %d · доверенные образы %d. Без эталонов доступны эвристики.", len(s.rules.Files), len(s.rules.Code), len(s.rules.Games), len(s.rules.Trusted)), len(s.rules.Files) > 0 && len(s.rules.Games) > 0)
	if s.req.After {
		s.step("Повторная сверка прежних снимков", 49)
		s.recall()
	}
	s.events()
	if s.ctx.Err() != nil {
		return
	}
	s.step("Журнал Microsoft Defender", 80)
	var d Trace
	if power(s.ctx, defenderScript, "", s.req.Days, &d) == nil {
		s.defender(d.Events)
		s.r.Stats.Events += int64(len(d.Events))
		s.extra("Microsoft Defender", fmt.Sprintf("Событий выбранных категорий %d", len(d.Events)), !d.Cut)
	} else {
		s.extra("Microsoft Defender", "Журнал обнаружений недоступен", false)
	}
	if s.req.Deep && s.ctx.Err() == nil {
		s.step("Хеши запущенных образов и файлов из PCA", 84)
		s.active()
		s.step("События запуска текущего пользователя", 86)
		s.securityStarts()
		s.registry()
		s.registryTraces(true, 88)
		s.step("Следы запусков Windows", 89)
		s.historyStores()
		s.step("Поиск образов PE в загрузках", 91)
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
		s.step("Проверка выбранных программ и архивов", 97)
		root, e := windows.KnownFolderPath(windows.FOLDERID_Downloads, 0)
		if e != nil || !localDisk(root) {
			root = ""
		}
		s.inspectLocal(root, s.archive, originalName)
	}
	if s.req.Journal && s.ctx.Err() == nil {
		s.step("Сопоставление переименований NTFS", 97)
		s.readJournal()
	}
	s.fileLinks()
	s.timeline()
	if s.req.Cross {
		i := len(s.r.Sources)
		s.browsers()
		for ; i < len(s.r.Sources); i++ {
			s.r.Sources[i].Optional = true
		}
		s.crossLink()
		s.zones()
	}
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
		s.add(Evidence{"", "Заголовок PE · память и диск", "Различия в структуре образа", filepath.Base(path) + " · память " + a + " · диск " + b + " · файл " + hash, "Файл мог быть обновлён после запуска. Сверьте сборку повторно.", k})
	}
}
func (s *Scan) signModules(observed map[string]string) {
	if s.ctx.Err() != nil {
		return
	}
	s.step("Подписи игровых модулей", 46)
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
	encoded := []string{}
	for _, p := range paths {
		encoded = append(encoded, base64.StdEncoding.EncodeToString([]byte(p)))
	}
	raw, _ := json.Marshal(encoded)
	var result struct {
		Items []struct{ Status, Publisher string }
	}
	if len(paths) > 0 && scriptInput(s.ctx, sigScript, "", 0, &result, string(raw)) == nil && len(result.Items) == len(paths) {
		for i, v := range result.Items {
			p := paths[i]
			key := strings.ToLower(p) + "|" + observed[p]
			pos, ok := s.moduleIndex[key]
			if !ok {
				continue
			}
			m := &s.r.Modules[pos]
			m.Signature = v.Status
			m.Signer = v.Publisher
			if v.Status != "Unavailable" && v.Status != "" {
				s.r.Stats.Signatures++
			}
			if v.Status == "HashMismatch" {
				s.add(Evidence{"", "Authenticode · путь модуля", "Нарушена целостность подписанного файла", m.Name + " · SHA-256 " + m.Hash, "Возможны повреждение файла или обновление. Проверьте источник.", "review"})
			}
		}
	}
	s.extra("Подписи вне каталога Windows", fmt.Sprintf("Статус получен для %d из %d. Отсутствие подписи не доказывает нарушение.", s.r.Stats.Signatures, all), int(s.r.Stats.Signatures) == all)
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
			s.add(Evidence{v.When, fmt.Sprintf("Sysmon %d · №%d + PCA + диск", v.ID, v.Record), "Нет файла процесса, обращавшегося к игре", filepath.Base(v.Image) + " · источник " + v.Guid + " · цель " + v.TargetGuid + " · отсутствие проверено " + now(), "Возможны перенос, обновление оверлея и удаление программы. PCA не устанавливает причину или время исчезновения.", "info"})
		}
	}
	s.extra("Контекст PCA", fmt.Sprintf("Связанных с игрой путей %d · сопоставлены с реестром и диском", reviewed), full)
}
