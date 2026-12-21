package main

import "fmt"

func (r *Report) summarize() {
	kinds, tags := map[string]int{}, map[string]int{}
	for _, e := range r.Evidence {
		kinds[e.Kind]++
		tags[e.Tag]++
	}
	if !r.Complete {
		r.Limited = true
	}
	c := r.Coverage
	if c == nil {
		c = &Coverage{}
	}
	mode := "Игра"
	if r.Mode == "dma" {
		mode = "Оборудование"
	}
	scope := "По выбранным источникам ограничений не выявлено"
	if r.Limited {
		scope = "Охват ограничен. Проверьте список источников."
	}
	if r.Cancelled {
		scope = "Проверка отменена"
	}
	r.describe()
	r.Summary = []string{
		"Nova Sentinel " + r.Build + " · " + mode + " · " + r.End,
		r.Outcome,
		fmt.Sprintf("Подтверждения %d · разбор %d · контекст %d", kinds["confirmed"], kinds["review"], kinds["info"]),
		fmt.Sprintf("Очистка %d · оборудование %d", tags["cleanup"], tags["hw"]),
		fmt.Sprintf("Проверено %d · пусто %d · частично %d · недоступно %d · неприменимо %d", c.Checked, c.Empty, c.Partial, c.Unavailable, c.NotApplicable),
		scope,
	}
	if note := r.sessionNote(); note != "" {
		r.Summary[2] = "За весь период · " + r.Summary[2]
		r.Summary = append(r.Summary, note)
	}
	if len(r.Constraints) > 0 {
		c := r.Constraints[0]
		r.Summary = append(r.Summary, "Ограничение · "+c.Name+" · "+c.Reason)
		if c.Action != "" {
			r.Summary = append(r.Summary, c.Action)
		}
	}
	for _, e := range r.Evidence {
		if e.Tag != "" && e.Kind == "review" {
			r.Summary = append(r.Summary, "Сверить вручную · "+e.Time+" · "+e.Source)
			break
		}
	}
}
