package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

func (s *Scan) activityCSV(data []byte) {
	if bytes.HasPrefix(data, []byte{255, 254}) {
		data = []byte(wideText(data[2:]))
	}
	r := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(data, []byte{239, 187, 191})))
	head, _, _ := bytes.Cut(data, []byte("\n"))
	if bytes.Count(head, []byte(";")) > bytes.Count(head, []byte(",")) {
		r.Comma = ';'
	}
	fields, e := r.Read()
	if e != nil {
		s.extra("Импорт SRUM", "Недоступна строка заголовка", false)
		return
	}
	app, ts := -1, -1
	for i, v := range fields {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "appid", "appname", "application", "executable", "exepath", "imagepath", "applicationpath":
			app = i
		case "timestamp", "time", "datetime", "starttime", "timestamp (utc)":
			ts = i
		}
	}
	if app < 0 || ts < 0 {
		s.extra("Импорт SRUM", "Нужны столбцы Application и Timestamp.", false)
		return
	}
	hits, read, skip := 0, 0, 0
	for read < 30000 {
		row, e := r.Read()
		if e == io.EOF {
			break
		}
		if e != nil || s.ctx.Err() != nil {
			skip++
			break
		}
		read++
		name := basename(strings.TrimSpace(row[app]))
		if !strings.HasSuffix(strings.ToLower(name), ".exe") {
			continue
		}
		t := parseTime(row[ts])
		if t.IsZero() {
			t, _ = time.Parse("2006-01-02 15:04:05", row[ts])
		}
		if t.IsZero() {
			skip++
			continue
		}
		if time.Since(t) < 0 || time.Since(t) > time.Duration(s.req.Days)*24*time.Hour {
			continue
		}
		if _, _, ok := s.keywordHit(name); ok || gameImage(name) {
			hits++
			s.dossier(name, "").note(stamp(t), "SRUM · импорт", "Интервал активности, не время запуска", name)
		}
	}
	s.extra("Импорт SRUM", fmt.Sprintf("Строк %d · совпало %d · пропуски %d. Подлинность CSV не проверена.", read, hits, skip), read > 0 && read < 30000 && skip == 0)
}

type baseline struct {
	Mode, Board string
	Devices     []struct{ Location, Profile string }
}

func (q Request) validateExtra() error {
	if q.Baseline != "" {
		var b baseline
		if q.Mode != "dma" || len(q.Baseline) > 512<<10 || json.Unmarshal([]byte(q.Baseline), &b) != nil || b.Mode != "dma" || len(b.Devices) == 0 || len(b.Devices) > 800 {
			return errors.New("выберите отчёт DMA Nova RP")
		}
	}
	if q.Mode != "game" && (q.Analyze || q.Journal || q.Archives || len(q.Inputs) > 0) {
		return errors.New("неверный режим проверки")
	}
	if len(q.Inputs) > 12 {
		return errors.New("выберите до 12 файлов")
	}
	total := 0
	for _, f := range q.Inputs {
		total += len(f.Data)
		if basename(f.Name) != f.Name || len(f.Name) > 260 || !script(f.Name) && !profile(f.Name) && !strings.HasSuffix(strings.ToLower(f.Name), ".csv") || len(f.Data) == 0 || total > 4<<20 {
			return errors.New("нужны скрипты, профили или CSV суммарно до 4 МиБ")
		}
	}
	return nil
}
func (s *Scan) compareBoard(prior string) {
	if s.r.Board != "" {
		s.extra("Платформа и BIOS", s.r.Board, true)
	} else {
		s.extra("Платформа и BIOS", "Нет данных модели", false)
	}
	if s.req.Baseline != "" {
		var b baseline
		if json.Unmarshal([]byte(s.req.Baseline), &b) != nil {
			return
		}
		prior = b.Board
		slots := map[string]string{}
		for _, d := range b.Devices {
			if d.Location != "" && validHash(d.Profile) {
				slots[d.Location] = d.Profile
			}
		}
		compared, delta := 0, 0
		for _, d := range s.r.Devices {
			if old, ok := slots[d.Location]; ok && !d.Partial {
				compared++
				if old != d.Profile {
					delta++
					s.add(Evidence{Time: "", Source: "Импорт отчёта PCI", Title: "Различие профилей · " + d.Name, Fact: old + " → " + d.Profile, Alternative: "Файл сравнения не заверен. Возможна замена платы или драйвера.", Kind: "info"})
				}
			}
		}
		s.extra("Сравнение с файлом", fmt.Sprintf("Совпавших расположений %d · различий %d", compared, delta), compared > 0)
	}
	if s.r.Board != "" && prior != "" && prior != s.r.Board {
		s.add(Evidence{Time: "", Source: "Платформа", Title: "Изменилась модель платы или версия BIOS", Fact: "Параметры отличаются от предыдущего отчёта", Alternative: "Возможна замена платы, обновление BIOS или другой компьютер. Обход блокировки не установлен.", Kind: "info"})
	}
}
