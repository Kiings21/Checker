package main

import (
	"encoding/json"
	"net/http"
)

// Export the original Go integers without a JavaScript number round-trip.
// The exact bytes must pass the same checks as a fresh Admin import.
// Build the reduced variant only on request, leaving the full scan intact.
func (r Report) transport(reduced bool) ([]byte, error) {
	if reduced {
		r.Cases = nil
		r.Chain = nil
		r.Log = nil
		if r.Session != nil {
			s := *r.Session
			s.Before = nil
			s.Activity = nil
			r.Session = &s
		}
		r.Sources = append(append([]Source(nil), r.Sources...), Source{Name: "Сокращённый экспорт", Detail: "Исключены карточки программ, дополнительные строки хронологии и журнал хода проверки. Сохранены находки, факты, модули, запуски и покрытие.", Optional: true, State: partial})
		r.Limited = true
		r.tally()
		if r.Status == green {
			r.Status = ""
		}
		r.summarize()
	}
	b, err := json.Marshal(r)
	if err != nil {
		return nil, errInput
	}
	if _, err = importReport(b); err != nil {
		return nil, errInput
	}
	return b, nil
}
func (a *App) sendReport(w http.ResponseWriter, req *http.Request) {
	r := a.state.Result
	if a.state.Running || r == nil || !reportID.MatchString(r.ID) || req.Header.Get("X-Report") != r.ID {
		w.WriteHeader(http.StatusConflict)
		json.NewEncoder(w).Encode(map[string]string{"error": "Отчёт изменился. Откройте актуальный результат."})
		return
	}
	reduced := req.Header.Get("X-Compact") == "1"
	b, err := r.transport(reduced)
	if err != nil {
		w.WriteHeader(http.StatusUnprocessableEntity)
		json.NewEncoder(w).Encode(map[string]string{"error": "Не удалось подготовить совместимый JSON. Попробуйте сократить период проверки."})
		return
	}
	w.Write(b)
}
