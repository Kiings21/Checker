package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Exact paths exist only inside this scan. Aggregate counters and relevant
// basenames are the only projection to the report.
type pathSet map[string]bool
type regIndex struct {
	From, To time.Time
	Paths    map[string]pathSet
}
type regDiff struct {
	Store                         string
	Before, After, Added, Missing int
	From, To                      string
}

var regStores = []string{"PCA", "UserAssist", "MUICache"}

func registryProgram(store, name string) string {
	switch store {
	case "UserAssist":
		name = rot13(name)
	case "MUICache":
		const suffix = ".FriendlyAppName"
		if len(name) <= len(suffix) || !strings.EqualFold(name[len(name)-len(suffix):], suffix) {
			return ""
		}
		name = name[:len(name)-len(suffix)]
	case "PCA":
	default:
		return ""
	}
	k := localKey(name)
	if !strings.HasSuffix(k, ".exe") || strings.ContainsRune(k, '�') {
		return ""
	}
	return k
}

func (s *Scan) compareIndex(a, b regIndex) {
	if !s.deepGame() || s.r.Registry == nil {
		return
	}
	defer func() { s.beforeIndex = regIndex{} }()
	if a.From.IsZero() || a.To.Before(a.From) || !b.From.After(a.To) || b.To.Before(b.From) || b.To.After(time.Now()) {
		s.availability("Реестр · состав", "Не удалось установить порядок снимков.", partial)
		return
	}
	s.lost = map[string][]regDiff{}
	for _, store := range regStores {
		x, y := a.Paths[store], b.Paths[store]
		if x == nil || y == nil {
			continue
		}
		diff := regDiff{Store: store, Before: len(x), After: len(y), From: a.From.UTC().Format(time.RFC3339Nano), To: b.To.UTC().Format(time.RFC3339Nano)}
		var lost []string
		for k := range x {
			if !y[k] {
				lost = append(lost, k)
			}
		}
		diff.Missing = len(lost)
		diff.Added = len(y) - len(x) + len(lost)
		s.r.Registry.Changes = append(s.r.Registry.Changes, diff)
		for _, k := range lost {
			if userArea(k) && !gameImage(k) && !cleaner(k) {
				s.lost[k] = append(s.lost[k], diff)
			}
		}
	}
	var skipped []string
	for _, store := range regStores {
		if a.Paths[store] == nil || b.Paths[store] == nil {
			skipped = append(skipped, store)
		}
	}
	note := ""
	if len(skipped) > 0 {
		note = " Пропущены " + strings.Join(skipped, ", ") + ". Раздел недоступен, изменился при чтении или превышен лимит."
	}
	n := len(s.r.Registry.Changes)
	s.counted("Реестр · состав", fmt.Sprintf("Сопоставлено %d из 3 хранилищ. Учитываются уникальные пути EXE.", n)+note, n, n == 3)
}

// A registry event and a thread event from Sysmon share one source.
// Require a separate deletion observation as well. A snapshot delta alone
// cannot establish the exact time or the actor responsible for the change.
func (s *Scan) linkEntryLoss(contacts []gameContact) {
	if !s.deepGame() || s.r.Registry == nil || s.trails.cut {
		return
	}
	byPath := map[string][]gameContact{}
	origins := map[string]int{}
	for _, e := range s.targetEvents {
		if e.ID == 1 {
			origins[e.Guid]++
		}
	}
	for _, c := range contacts {
		k := localKey(c.Start.Image)
		if origins[c.Start.Guid] == 1 && s.eligibleThread(c, k) {
			byPath[k] = append(byPath[k], c)
		}
	}
	self := map[string][]regRemoval{}
	if s.r.Registry.LogRead && !s.r.Registry.LogPartial {
		for _, v := range s.regEvents {
			if (v.OwnPCA || v.OwnEntry) && v.Action == "DeleteValue" && knownActor(v.Guid) {
				k := localKey(v.Image)
				if k != "" && userArea(k) && !cleaner(k) {
					self[k] = append(self[k], v)
				}
			}
		}
	}
	keys := make([]string, 0, len(s.lost)+len(self))
	for k := range s.lost {
		keys = append(keys, k)
	}
	for k := range self {
		if len(s.lost[k]) == 0 {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		if s.ctx != nil && s.ctx.Err() != nil {
			return
		}
		lost := s.lost[k]
		var d witness
		for _, w := range s.trails.byPath[k] {
			if (w.kind != "audit" && w.kind != "bin") || s.trails.blocked[w.kind] {
				continue
			}
			if d.kind != "" {
				d = witness{}
				break
			}
			d = w
		}
		name := basename(k)
		// A single deletion is interesting only with object-specific context.
		if d.kind == "" {
			if len(byPath[k]) == 1 && len(self[k]) == 1 {
				c, v := byPath[k][0], self[k][0]
				if sameActorAfter(c, v) {
					s.add(Evidence{Rule: "registry-gap", Tag: "cleanup", Run: c.Game.Record, Time: v.When, Source: sysref(c.Action) + " + Sysmon 12 · " + v.Store, Title: "Удаление собственной записи после обращения к игре", Fact: name + " · оба события получены из Sysmon. Нет отдельного подтверждения удаления файла.", Alternative: "Проверьте штатное обновление, деинсталляцию и работу оверлеев."})
					continue
				}
			}
			if len(lost) > 0 {
				if _, specific := s.product(k); specific || len(lost) > 1 {
					s.add(Evidence{Rule: "registry-gap", Tag: "cleanup", Title: "Изменилась история программы", Source: storeList(lost), Fact: name + " · запись была в первом снимке и отсутствует во втором. Точное время неизвестно.", Alternative: "Обновление, очистка профиля или обслуживание Windows. Имя не устанавливает назначение файла."})
				}
			}
			continue
		}
		var f observation
		var actor string

		if len(self[k]) == 1 {
			v := self[k][0]
			t := parseTime(v.When)
			if !t.IsZero() && !d.at.Before(t) && d.at.Sub(t) <= 10*time.Minute {
				actor = v.Guid
				f = obs(fmt.Sprintf("Sysmon 12 · %s №%d", v.Store, v.Record), "evtx", "reg-delete", name, v.When)
			}
		}
		if f.Source == "" && len(self[k]) == 0 && len(lost) > 0 && !d.at.Before(parseTime(lost[0].From)) && !d.at.After(parseTime(lost[0].To)) {
			f = obs(storeList(lost), "registry", "reg-gap", name, lost[0].From)
			f.End = lost[0].To
		}
		if f.Source == "" {
			continue
		}
		e := Evidence{Rule: "registry-gap", Tag: "cleanup", Time: stamp(d.at), Source: f.Source + " + " + d.source, Title: "Изменение реестра и удаление программы", Fact: name + " · совпали пути в истории и в данных об удалении. Содержимое удалённого файла неизвестно.", Alternative: "Сверьте обновление программы, карантин, удаление оверлея и штатную очистку профиля.", Facts: []observation{f, factOf(d, name)}}
		if len(byPath[k]) == 1 && !s.regTraceCut {
			c := byPath[k][0]
			t := parseTime(c.Action.When)
			if !t.IsZero() && !t.After(parseTime(f.Start)) && d.at.Sub(t) <= 10*time.Minute && (actor == "" || sameActorAfter(c, self[k][0])) {
				e.Run = c.Game.Record
				e.Rule = "thread-registry-removal"
				e.Title = "Создание потока в игре и исчезновение следов программы"
				e.Source = sysref(c.Action) + " + " + e.Source
				thread := sysFact(c.Action, "thread", name)
				e.History = processHistory(c.Start)
				thread.SHA256 = c.Start.Hash
				e.Facts = append([]observation{thread}, e.Facts...)
			}
		}
		s.add(e)
		if s.regHandled == nil {
			s.regHandled = map[string]bool{}
		}
		s.regHandled[k] = true
	}
}
func storeList(d []regDiff) string {
	var names []string
	for _, v := range d {
		names = append(names, v.Store)
	}
	return "Снимки реестра · " + strings.Join(names, ", ")
}
func removalProof(e *Evidence) bool {
	if len(e.Facts) != 3 || e.Run <= 0 || e.Tag != "cleanup" {
		return false
	}
	a, b, c := e.Facts[0], e.Facts[1], e.Facts[2]
	start, lo, hi, end := parseTime(a.Start), parseTime(b.Start), parseTime(b.End), parseTime(c.Start)
	if a.Start != a.End || a.Source == b.Source || c.Start != c.End || a.Source == c.Source || b.Source == c.Source || a.Class != "evtx" || a.Axis != "thread" || !validHash(a.SHA256) || a.Object != b.Object || b.Object != c.Object || basename(a.Object) != a.Object || !strings.HasSuffix(a.Object, ".exe") || len(a.Parents)+len(b.Parents)+len(c.Parents) > 0 {
		return false
	}
	if c.Class != "security" && c.Class != "recycle" || c.Axis != "delete" || start.IsZero() || lo.Before(start) || hi.Before(lo) || end.Before(lo) || end.Sub(start) > 10*time.Minute || end.After(time.Now()) || hi.After(time.Now()) {
		return false
	}
	thread, ok := eventRecord(a.Source, "Sysmon 8 · №")
	if !ok || thread <= e.Run {
		return false
	}
	if b.Class == "registry" {
		return b.Axis == "reg-gap" && hi.After(lo) && !end.After(hi)
	}
	if b.Class != "evtx" || b.Axis != "reg-delete" || !hi.Equal(lo) {
		return false
	}
	for _, store := range regStores {
		if del, ok := eventRecord(b.Source, "Sysmon 12 · "+store+" №"); ok && del > thread {
			return true
		}
	}
	return false
}

func eventRecord(source, prefix string) (int64, bool) {
	tail, ok := strings.CutPrefix(source, prefix)
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(tail, 10, 64)
	return n, err == nil && n > 0 && strconv.FormatInt(n, 10) == tail
}

func (s *Scan) eligibleThread(c gameContact, k string) bool {
	x, v, g := c.Start, c.Action, c.Game
	if v.ID != 8 || x.ID != 1 || g.ID != 1 || v.OtherUser || x.OtherUser || g.OtherUser || !knownActor(x.Guid) || !knownActor(g.Guid) || strings.EqualFold(x.Guid, g.Guid) {
		return false
	}
	if v.Guid != x.Guid || v.TargetGuid != g.Guid || !strings.EqualFold(v.Target, g.Image) || !gameImage(g.Image) || localKey(v.Image) != k {
		return false
	}
	if !strings.HasSuffix(k, ".exe") || !userArea(k) || cleaner(k) || isGame(k) || !validHash(x.Hash) || s.trusted(x.Hash) {
		return false
	}
	a, b, t := parseTime(x.When), parseTime(g.When), parseTime(v.When)
	return x.Record > 0 && g.Record > 0 && v.Record > x.Record && v.Record > g.Record && !a.IsZero() && !b.IsZero() && !t.Before(a) && !t.Before(b) && !t.After(time.Now())
}

func sameActorAfter(c gameContact, v regRemoval) bool {
	return strings.EqualFold(c.Action.Guid, v.Guid) && v.Record > c.Action.Record && near(c.Action.When, v.When, 10*time.Minute) && !parseTime(v.When).Before(parseTime(c.Action.When))
}

// Accept old count-only reports. Never interpret a missing store as zero.
func (r Report) validRegChanges() bool {
	if r.Registry == nil || len(r.Registry.Changes) == 0 {
		return true
	}
	if (r.Build != build && r.Build != previousUI && r.Build != previousPatch && r.Build != registryBuild) || r.Mode != "game" || len(r.Registry.Changes) > len(regStores) {
		return false
	}
	seen := map[string]bool{}
	for _, d := range r.Registry.Changes {
		if seen[d.Store] || d.Store != "PCA" && d.Store != "MUICache" && d.Store != "UserAssist" {
			return false
		}
		seen[d.Store] = true
		if d.Before < 0 || d.Before > 20000 || d.After < 0 || d.After > 20000 || d.Missing < 0 || d.Missing > d.Before || d.Added < 0 || d.Added > d.After || d.After-d.Added != d.Before-d.Missing {
			return false
		}
		start, end := parseTime(d.From), parseTime(d.To)
		if start.IsZero() || !end.After(start) || start.Before(parseTime(r.Start)) || !end.Before(parseTime(r.End).Add(time.Second)) {
			return false
		}
		if first := r.Registry.Changes[0]; d.From != first.From || d.To != first.To {
			return false
		}
	}
	return true
}
func (r Report) supportsRegFinding(e Evidence) bool {
	if (r.Build != build && r.Build != previousUI && r.Build != previousPatch && r.Build != registryBuild) || r.Registry == nil || !removalProof(&e) {
		return false
	}
	linked := 0
	for _, g := range r.Runs {
		if g.Record != e.Run {
			continue
		}
		t := parseTime(e.Facts[0].Start)
		if !gameImage(g.Game) || parseTime(g.Start).IsZero() || t.Before(parseTime(g.Start)) || g.End != "" && t.After(parseTime(g.End)) {
			return false
		}
		linked++
	}
	if linked != 1 {
		return false
	}
	b := e.Facts[1]
	if b.Class == "registry" {
		const prefix = "Снимки реестра · "
		names, ok := strings.CutPrefix(b.Source, prefix)
		if !ok {
			return false
		}
		available := map[string]bool{}
		for _, d := range r.Registry.Changes {
			if d.Missing > 0 && d.From == b.Start && d.To == b.End {
				available[d.Store] = true
			}
		}
		for _, store := range strings.Split(names, ", ") {
			if !available[store] {
				return false
			}
			delete(available, store)
		}
		return true
	}
	if !r.Registry.LogRead || r.Registry.LogPartial {
		return false
	}
	for _, store := range regStores {
		if r.Registry.Deletions[store] > 0 && strings.HasPrefix(b.Source, "Sysmon 12 · "+store+" №") {
			return true
		}
	}
	return false
}

// Inferred aliases are for informational history joins only. No path obtained
// from shell substitution is used to read a file or to promote a finding.
func assistKey(decoded string, folders map[string]string) string {
	if strings.HasPrefix(decoded, "{") {
		id, rest, ok := strings.Cut(decoded, "\\")
		root := folders[strings.ToLower(id)]
		if !ok || root == "" {
			return ""
		}
		decoded = root + "\\" + rest
	}
	k := localKey(decoded)
	if !strings.HasSuffix(k, ".exe") || !userArea(k) || strings.ContainsRune(k, '�') {
		return ""
	}
	return k
}

func (s *Scan) indexAssist(records []regItem, folders map[string]string, complete bool) {
	if !s.deepGame() || !complete {
		return
	}
	for _, it := range records {
		if !it.AssistLayout || it.Source != "UserAssist" || it.When.IsZero() || it.When.After(time.Now()) {
			continue
		}
		path := firstNonEmpty(it.Path, it.Name)
		key := assistKey(path, folders)
		if key == "" {
			continue
		}
		source := "UserAssist"
		if strings.HasPrefix(path, "{") {
			source += " · папка выведена по GUID"
		}
		s.assist = append(s.assist, launchRecord{path: key, source: source, at: it.When})
	}
}

// Only a candidate for the same deletion can supersede a dated shell entry.
func relevantLaunch(launch witness, rows []witness) bool {
	for _, d := range rows {
		if (d.kind == "audit" || d.kind == "bin") && !launch.at.After(d.at) && d.at.Sub(launch.at) <= 10*time.Minute {
			return true
		}
	}
	return false
}
func (s *Scan) addAssistHistory() {
	for _, a := range s.assist {
		if s.regHandled[a.path] {
			continue
		}
		rows := s.trails.byPath[a.path]
		if len(rows) == 0 {
			continue
		}
		hasLaunch := false
		for _, w := range rows {
			if w.kind == "launch" && relevantLaunch(w, rows) {
				hasLaunch = true
				break
			}
		}
		if !hasLaunch {
			s.retain(a.path, "assist", a.source, a.at)
		}
	}
	s.assist = nil
}
