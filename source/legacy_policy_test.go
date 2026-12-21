package main

// Regression oracle for historical 3.6 fixtures only. Not linked into either EXE.
func (s *Scan) publish(cancel bool) {
	r := &s.r
	byID := map[int64]int{}
	for _, v := range r.Runs {
		if !knownActor(v.GUID) {
			continue
		}
		id := v.Record
		if id <= 0 {
			continue
		}
		byID[id] = len(r.Results)
		r.Results = append(r.Results, RunResult{Record: id, Game: v.Game, Start: v.Start, Selected: r.Session != nil && v.GUID == r.Session.GUID, Loads: v.Loads})
	}
	for i := range r.Evidence {
		e := &r.Evidence[i]
		// CONFLICT: legacy single-source candidates are context in the published report.
		switch e.rank() {
		case 2:
			if r.Publisher == "" || len(s.rules.Files) == 0 || len(s.rules.Games) == 0 {
				e.Kind = "info"
			}
		case 1:
			e.Kind = "review"
		default:
			e.Kind = "info"
		}
		if j, ok := byID[e.Run]; ok {
			x := &r.Results[j]
			switch e.Kind {
			case "confirmed":
				x.Confirmed++
			case "review":
				x.Review++
			default:
				x.Info++
			}
		}
	}
	if r.Mode == "game" && !cancel && (r.Publisher == "" || len(s.rules.Files) == 0 || len(s.rules.Games) == 0) {
		s.availability("Эталоны игры и модулей", "Нет полного подписанного каталога. Подтверждение по SHA-256 недоступно.", unavailable)
	}
	r.finish(cancel)
	r.hideIdentifiers()
}
