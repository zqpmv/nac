// Package i18n хранит тексты интерфейса на русском и английском.
package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

//go:embed locales/*.json
var files embed.FS

// Languages перечисляет языки. Первый используется, если браузер не просит ни одного из них.
var Languages = []string{"en", "ru"}

type Catalog map[string]map[string]string

// Load читает тексты и проверяет, что на всех языках есть одни и те же ключи.
func Load() (Catalog, error) {
	c := Catalog{}
	for _, lang := range Languages {
		b, err := files.ReadFile("locales/" + lang + ".json")
		if err != nil {
			return nil, err
		}
		var texts map[string]string
		if err := json.Unmarshal(b, &texts); err != nil {
			return nil, fmt.Errorf("%s: %w", lang, err)
		}
		c[lang] = texts
	}
	return c, c.check()
}

func (c Catalog) check() error {
	for _, a := range Languages {
		for key, text := range c[a] {
			if text == "" {
				return fmt.Errorf("%s: empty text for %q", a, key)
			}
			for _, b := range Languages {
				if _, ok := c[b][key]; !ok {
					return fmt.Errorf("%s: no text for %q", b, key)
				}
			}
		}
	}
	return nil
}

// T возвращает текст. Неизвестный ключ считается ошибкой, чтобы опечатку в шаблоне было видно сразу.
func (c Catalog) T(lang, key string) (string, error) {
	text, ok := c[lang][key]
	if !ok {
		return "", fmt.Errorf("i18n: no text %q for %q", key, lang)
	}
	return text, nil
}

// Alert возвращает текст уведомления. Число подставляется туда, где для него есть место.
func (c Catalog) Alert(lang, name string, count int) (string, error) {
	text, err := c.T(lang, "alert."+name)
	return strings.ReplaceAll(text, "%d", strconv.Itoa(count)), err
}

// Known сообщает, поддерживается ли язык.
func Known(lang string) bool {
	for _, l := range Languages {
		if l == lang {
			return true
		}
	}
	return false
}

// Match выбирает язык по заголовку Accept-Language.
func Match(header string) string {
	best, bestQ := Languages[0], 0.0
	for part := range strings.SplitSeq(header, ",") {
		tag, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		q := 1.0
		if v, ok := strings.CutPrefix(strings.TrimSpace(params), "q="); ok {
			parsed, err := strconv.ParseFloat(v, 64)
			if err != nil {
				continue
			}
			q = parsed
		}
		base, _, _ := strings.Cut(strings.ToLower(tag), "-")
		if Known(base) && q > bestQ {
			best, bestQ = base, q
		}
	}
	return best
}
