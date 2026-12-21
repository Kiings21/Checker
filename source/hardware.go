package main

import (
	"bufio"
	"bytes"
	"fmt"
	"slices"
	"strings"
	"time"
)

type pciSnapshot struct {
	Fallback                     bool
	Board                        string
	List                         []Device
	Instances, Adapters          []string
	Dma, HVConfigured, HVRunning *bool
	VBS                          *int
	AdapterRead                  bool
}

func (s *Scan) hw(at time.Time, src, title, fact, kind string) {
	b := single
	if kind == "review" {
		b = hardwareInstall
	}
	s.add(Evidence{basis: b, Time: stamp(at), Source: src, Title: title, Fact: fact, Tag: "hw", Kind: kind, Alternative: "Возможны Windows Update, сбой драйвера, лабораторная плата или диагностика памяти. Сверьте модель, слот и историю установки."})
}
func (s *Scan) guard(p pciSnapshot) {
	if p.VBS == nil || *p.VBS < 0 || *p.VBS > 2 || p.HVConfigured == nil || p.HVRunning == nil {
		s.extra("VBS / HVCI", "Win32_DeviceGuard не вернул все состояния", false)
	} else {
		v := []string{"не включена", "включена, не запущена", "запущена"}
		yn := map[bool]string{true: "да", false: "нет"}
		s.extra("VBS / HVCI", fmt.Sprintf("VBS · %s. HVCI настроена · %s, запущена · %s", v[*p.VBS], yn[*p.HVConfigured], yn[*p.HVRunning]), true)
	}
	// CONFLICT: capability 3 is not a running-state flag.
	s.availability("Kernel DMA Protection · активность", "Проверить вручную в msinfo32. Доступность DMA не означает включение защиты.", unavailable)
}

// A burst of distinct PCI instances often occurs when several drivers are
// serviced at once. This heuristic can only lower the review priority.
func installBurst(installs map[string]time.Time, t time.Time) bool {
	if t.IsZero() {
		return false
	}
	n := 0
	for id, at := range installs {
		if id != "" && !at.IsZero() && t.Sub(at).Abs() <= 2*time.Minute {
			n++
			if n >= 3 {
				return true
			}
		}
	}
	return false
}
func (s *Scan) hardwareContext(p pciSnapshot, installs map[string]time.Time, tools []launchRecord) {
	adapters := map[string]bool{}
	for _, v := range p.Adapters {
		adapters[strings.ToUpper(v)] = true
	}
	s.counted("Сетевые адаптеры", "PCI в Win32_NetworkAdapter. При ошибке сравнение отключено.", len(adapters), p.AdapterRead)
	seenGroup := map[string]bool{}
	for i, d := range p.List {
		id, ok := parsePCI(d.ID)
		if !ok || d.Partial || p.Fallback {
			continue
		}
		var instance string
		if len(p.Instances) == len(p.List) && strings.HasPrefix(strings.ToUpper(p.Instances[i]), strings.ToUpper(d.ID)+`\`) {
			instance = strings.ToUpper(p.Instances[i])
		}
		model := id.Ven + ":" + id.Dev + ":" + id.Sub
		var facts []string
		net := strings.EqualFold(d.Class, "Net")
		if net && p.AdapterRead && instance != "" && !adapters[instance] {
			facts = append(facts, "нет соответствия Win32_NetworkAdapter")
		}
		if d.Problem == "28" || d.Problem == "43" {
			facts = append(facts, "код "+d.Problem)
		}
		if id.Sub == "" || id.Sub == "00000000" {
			facts = append(facts, "SUBSYS не указан или нулевой")
		}
		if _, fpga := fpgaVendors[id.Ven]; fpga && (net || strings.EqualFold(d.Class, "Display") || strings.EqualFold(d.Class, "Media")) {
			facts = append(facts, "FPGA с классом "+d.Class)
		}
		mismatch := false
		if profile, ok := s.rules.DeviceProfiles[model]; ok && s.r.Publisher != "" {
			codes := pciClassPattern.FindAllStringSubmatch(d.Compatible, -1)
			if len(codes) > 0 && !slices.ContainsFunc(codes, func(x []string) bool { return strings.EqualFold(x[1], profile.Class) }) {
				mismatch = true
				facts = append(facts, "базовый класс вне эталона")
			}
			if id.Rev != "" && !slices.Contains(profile.Revisions, id.Rev) {
				mismatch = true
				facts = append(facts, "REV вне эталона")
			}
		}
		if len(facts) == 0 {
			continue
		}
		s.hw(time.Time{}, "PnP · PCI", "Проверить свойства контроллера", model+" · "+strings.Join(facts, " · "), "info")
		t, found := installs[instance]
		if !found || instance == "" {
			continue
		}
		s.hw(t, "SetupAPI", "Начало установки устройства", model+" · результат установки неизвестен", "info")
		group := d.Group
		if group == "" {
			group = instance
		}
		burst := installBurst(installs, t)
		if burst {
			s.hw(t, "SetupAPI", "Несколько устройств устанавливались рядом по времени", model+" · возможна пакетная установка драйверов", "info")
		}
		for _, x := range tools {
			if x.at.Sub(t).Abs() > 10*time.Minute {
				continue
			}
			k := "info"
			if mismatch && !seenGroup[group] && !burst && !t.IsZero() && !x.at.IsZero() && !x.at.After(time.Now()) && !t.After(time.Now()) && (x.path == "pcileech.exe" || x.path == "memprocfs.exe") {
				k = "review"
			}
			if k == "review" {
				seenGroup[group] = true
				s.add(Evidence{Rule: "pci-install", basis: hardwareInstall, Kind: k, Time: stamp(t), Source: "PnP + SetupAPI + Prefetch", Tag: "hw", Title: "Установка устройства и запуск инструмента", Fact: model + " · " + x.path, Alternative: "Возможны лабораторная плата, диагностика памяти или Windows Update. Сверьте устройство и назначение инструмента.", Facts: []observation{obs("PnP", "hardware", "configuration", model, ""), obs("Prefetch", "execution_cache", "activity", basename(x.path), stamp(x.at)), obs("SetupAPI", "setup", "setup", model, stamp(t))}})
				continue
			}
			s.hw(t, "PnP + SetupAPI + Prefetch", "Установка устройства и запуск инструмента", model+" · "+x.path+" · "+stamp(x.at), k)
		}
	}
}

// Only complete PCI device-install headers. The log uses local wall time.
// TODO(verify): требует сверки на реальных данных для локализованных заголовков.
func setupEvents(b []byte, loc *time.Location, now time.Time, days int) (map[string]time.Time, bool) {
	out := map[string]time.Time{}
	if bytes.HasPrefix(b, []byte{255, 254}) {
		if len(b)%2 != 0 {
			return out, false
		}
		b = []byte(wideText(b[2:]))
	}
	if bytes.IndexByte(b, 0) >= 0 {
		return out, false
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	pending := ""
	full := true
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, ">>>  [") || strings.HasPrefix(line, ">>> [") {
			pending = ""
			upper := strings.ToUpper(line)
			if strings.Contains(upper, "[DEVICE INSTALL") && strings.HasSuffix(upper, "]") {
				if _, v, ok := strings.Cut(upper, ` - PCI\`); ok {
					pending = `PCI\` + strings.TrimSuffix(v, "]")
				}
			}
			continue
		}
		if pending == "" {
			continue
		}
		if strings.HasPrefix(line, ">>>") {
			content := strings.TrimSpace(line[3:])
			val, modern := strings.CutPrefix(content, "Section start ")
			if !modern {
				val, _ = strings.CutSuffix(content, ": Section start")
			}
			val = strings.TrimSpace(val)
			t, e := time.ParseInLocation("2006/01/02 15:04:05", val, loc)
			if e != nil {
				full = false
			} else if !t.After(now) && now.Sub(t) <= time.Duration(days)*24*time.Hour && t.After(out[pending]) {
				out[pending] = t
			}
		} else {
			full = false
		}
		pending = ""
	}
	return out, full && pending == "" && sc.Err() == nil
}
