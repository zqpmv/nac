package web

import (
	"fmt"
	"html/template"
)

// Значки рисуются линиями на сетке 16×16. Они встроены в страницу, поэтому берут цвет текста.
var icons = map[string]string{
	"overview": `<path d="M2 2h5v5H2zM9 2h5v5H9zM2 9h5v5H2zM9 9h5v5H9z"/>`,
	"sessions": `<path d="M1 8h3l2-5 4 10 2-5h3"/>`,
	"history":  `<circle cx="8" cy="8" r="6"/><path d="M8 4.5V8l2.5 1.5"/>`,
	"devices":  `<path d="M2 3h12v8H2zM5.5 14h5M8 11v3"/>`,
	"groups":   `<path d="M8 2l6 3-6 3-6-3zM2 8l6 3 6-3M2 11l6 3 6-3"/>`,
	"policies": `<path d="M8 1.5l5.5 2v4c0 3.5-2.3 5.8-5.5 7-3.2-1.2-5.5-3.5-5.5-7v-4z"/><path d="M5.5 8l2 2 3-3.5"/>`,
	"switches": `<path d="M1.5 5h13v6h-13zM4 8.5v0M6.5 8.5v0M9 8.5v0M11.5 8.5v0"/>`,
	"vlans":    `<circle cx="8" cy="3" r="1.5"/><circle cx="3" cy="13" r="1.5"/><circle cx="13" cy="13" r="1.5"/><path d="M8 4.5V8M3 11.5V8h10v3.5"/>`,
	"nodes":    `<path d="M2 2.5h12v4.5H2zM2 9h12v4.5H2zM4.5 4.8v0M4.5 11.3v0"/>`,
	"alerts":   `<path d="M3.5 11.5V7a4.5 4.5 0 0 1 9 0v4.5M2 11.5h12M6.5 14h3"/>`,
	"admins":   `<circle cx="8" cy="5" r="3"/><path d="M2.5 14c.5-3 2.8-4.5 5.5-4.5s5 1.5 5.5 4.5"/>`,
	"audit":    `<path d="M3 1.5h10v13H3zM5.5 5h5M5.5 8h5M5.5 11h3"/>`,
	"search":   `<circle cx="7" cy="7" r="4.5"/><path d="M10.5 10.5L14 14"/>`,
	"menu":     `<path d="M2 4h12M2 8h12M2 12h12"/>`,
	"check":    `<path d="M3 8.5l3.5 3.5L13 4.5"/>`,
	"next":     `<path d="M6 3l5 5-5 5"/>`,
}

func icon(name string) (template.HTML, error) {
	body, ok := icons[name]
	if !ok {
		return "", fmt.Errorf("unknown icon %q", name)
	}
	return template.HTML(`<svg class="icon" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">` + body + `</svg>`), nil
}
