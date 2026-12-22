package main

import (
	"bytes"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Program Compatibility Assistant on supporting versions of Windows 11.
// Only parse the path and UTC timestamp of a local .exe. Never evaluate a path.
// https://artefacts.help/windows_pca.html
const pcaLog = "PCA · журнал запусков"

func launchRows(data []byte, now time.Time, days int) ([]launchRecord, bool) {
	if len(data) > 4<<20 || days <= 0 {
		return nil, false
	}
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	var txt string
	switch {
	case bytes.HasPrefix(data, []byte{0xff, 0xfe}) || len(data) >= 4 && data[1] == 0 && data[3] == 0:
		if len(data)%2 != 0 {
			return nil, false
		}
		data = bytes.TrimPrefix(data, []byte{0xff, 0xfe})
		if len(data) >= 2 && le.Uint16(data[len(data)-2:]) == 0 {
			data = data[:len(data)-2]
		}
		for n := 0; n < len(data); n += 2 {
			if le.Uint16(data[n:]) == 0 {
				return nil, false
			}
		}
		txt = wideText(data)
	default:
		if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
			return nil, false
		}
		txt = string(data)
	}
	out := []launchRecord{}
	full := true
	for n := 0; txt != ""; n++ {
		if n >= 40000 || len(out) >= 10000 {
			return out, false
		}
		var line string
		line, txt, _ = strings.Cut(txt, "\n")
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			continue
		}
		p, t, ok := strings.Cut(line, "|")
		if !ok || len(line) > 1200 || strings.ContainsRune(line, '�') {
			full = false
			continue
		}
		if strings.HasPrefix(p, "\\\\") || !strings.HasSuffix(strings.ToLower(p), ".exe") {
			continue
		}
		dt, err := time.Parse("2006-01-02 15:04:05", t)
		if err != nil || dt.After(now) || localKey(p) == "" {
			full = false
			continue
		}
		if now.Sub(dt) > time.Duration(days)*24*time.Hour || !(gameImage(p) || userArea(p)) {
			continue
		}
		out = append(out, launchRecord{dt, p, pcaLog, "", 0})
	}
	return out, full
}
func (s *Scan) addPCA(data []byte) {
	rows, full := launchRows(data, time.Now(), s.req.Days)
	for _, v := range rows {
		s.starts = append(s.starts, v)
		if label, ok := s.product(v.path); ok {
			s.add(Evidence{Source: pcaLog, Time: stamp(v.at), Title: "Имя из списка наблюдения в журнале PCA", Fact: basename(v.path) + " · " + label, Alternative: "Это отметка на компьютере. Неизвестны пользователь, содержимое и связь с игрой."})
		}
	}
	s.counted(pcaLog, fmt.Sprintf("Отметок для игры и пользовательских каталогов %d. Без SID. Показана последняя доступная отметка пути.", len(rows)), len(rows), full)
}

// No SID, logon id, PID or full path is exposed in the exported interval.
type gameWindow struct {
	Game, Start, End string
	Open, Close      int64
}

func auditedWindows(input []Event, now time.Time) []gameWindow {
	ev := append([]Event(nil), input...)
	sort.Slice(ev, func(i, j int) bool { return ev[i].Record < ev[j].Record })
	type pair struct {
		start Event
		bad   bool
	}
	open := map[string]pair{}
	count := map[int64]int{}
	for _, v := range ev {
		count[v.Record]++
	}
	var out []gameWindow
	// 4688 and 4689 refer to the current account and logon. PID reuse or
	// missing records never justify guessing when the game exited.
	for _, v := range ev {
		k := strings.ToLower(v.Channel + "/" + v.PID)
		at := parseTime(v.When)
		if v.Record <= 0 || count[v.Record] != 1 || v.OtherUser || v.Channel == "" || v.Channel == "0x0" || v.PID == "" || v.PID == "0x0" || at.After(now) || at.IsZero() || localKey(v.Image) == "" {
			delete(open, k)
			continue
		}
		prev, exists := open[k]
		switch v.ID {
		case 4688:
			open[k] = pair{v, exists}
		case 4689:
			delete(open, k)
			start := parseTime(prev.start.When)
			if !exists || prev.bad || !gameImage(v.Image) || !strings.EqualFold(v.Image, prev.start.Image) || !at.After(start) || at.Sub(start) > 24*time.Hour {
				continue
			}
			out = append(out, gameWindow{basename(v.Image), prev.start.When, v.When, prev.start.Record, v.Record})
		}
	}
	return out
}
func (s *Scan) attachWindows() {
	for _, a := range s.windows {
		ai := parseTime(a.Start)
		best := -1
		for i, r := range s.r.Runs {
			if !strings.EqualFold(a.Game, r.Game) || ai.Sub(parseTime(r.Start)).Abs() > 3*time.Second {
				continue
			}
			if best != -1 {
				best = -2
				break
			}
			best = i
		}
		if best >= 0 && s.r.Runs[best].End == "" && s.r.Runs[best].Record == 0 && s.r.Runs[best].Source == fmt.Sprintf("Security 4688 · №%d", a.Open) && parseTime(a.End).After(parseTime(s.r.Runs[best].Start)) {
			s.r.Runs[best].End = a.End
			s.r.Runs[best].Source += fmt.Sprintf(" + 4689 №%d", a.Close)
		} else if best == -1 && len(s.r.Runs) < 40 {
			s.r.Runs = append(s.r.Runs, GameRun{Game: a.Game, Start: a.Start, End: a.End, Source: fmt.Sprintf("Security 4688 №%d + 4689 №%d", a.Open, a.Close)})
		}
	}
	sort.SliceStable(s.r.Runs, func(i, j int) bool { return parseTime(s.r.Runs[i].Start).After(parseTime(s.r.Runs[j].Start)) })
}

// Same path at a launch and at a later deletion. This does not show
// interaction with a game, even when both occurred in its lifetime.
func (s *Scan) launchResidue(k string, rows []witness) {
	var deletion witness
	for _, w := range rows {
		if w.kind != "audit" && w.kind != "bin" {
			continue
		}
		if deletion.kind != "" {
			return
		}
		deletion = w
	}
	if deletion.kind == "" || cleaner(k) || gameImage(k) {
		return
	}
	t := deletion.at
	var activity witness
	for _, x := range rows {
		if (x.kind != "launch" && x.kind != "assist") || t.Before(x.at) || t.Sub(x.at) > 10*time.Minute {
			continue
		}
		if !activity.at.IsZero() && activity.at.Sub(x.at).Abs() > 3*time.Second {
			return
		}
		if activity.at.IsZero() || x.source == "Security 4688" {
			activity = x
		}
	}
	if activity.kind == "" {
		return
	}
	var span gameWindow
	for _, w := range s.windows {
		if activity.at.Before(parseTime(w.Start)) || activity.at.After(parseTime(w.End)) {
			continue
		}
		if span.Game != "" {
			return
		}
		span = w
	}
	_, specific := s.product(k)
	if span.Game == "" && !specific {
		return
	}
	note := "Связь с игрой не установлена."
	if span.Game != "" {
		note = fmt.Sprintf("Отметка во время %s · Security №%d–%d. Доступ к игре не установлен.", span.Game, span.Open, span.Close)
	}
	name := basename(k)
	f := obs(activity.source, "execution_cache", "activity", name, stamp(activity.at))
	if activity.source == "Security 4688" {
		f.Class = "security"
		f.Attribution = "account"
	}
	title := "После отметки запуска удалён файл по тому же пути"
	if activity.kind == "assist" {
		f.Class = "registry"
		f.Attribution = "account"
		title = "Отметка UserAssist и последующее удаление по тому же пути"
		note += " Метка оболочки текущего профиля. При подстановке GUID использовано текущее расположение папки."
	}
	s.add(Evidence{Time: stamp(t), Tag: "cleanup", Rule: "activity-residue", Facts: []observation{f, factOf(deletion, name)}, Source: activity.source + " + " + deletion.source, Title: title, Fact: name + " · " + note, Alternative: "Возможны установщик, автообновление, очистка или карантин. Тождество содержимого и пользовательское намерение неизвестны."})
}
