package web

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/zqpmv/nac/internal/i18n"
	"github.com/zqpmv/nac/internal/store"
)

// Каждый текст, который упоминается в коде и шаблонах, должен быть в каталоге, а лишних в нём быть не должно.
func TestTexts(t *testing.T) {
	texts, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}
	used := map[string]bool{}
	for _, src := range []struct{ glob, pattern, prefix string }{
		{"templates/*.html", `\.T "([^"]+)"`, ""},
		{"templates/*.html", `link \. "[^"]+" "([^"]+)"`, ""},
		{"enroll/*", `t "([a-z._]+)"`, ""},
		{"*.go", `"(page\.[a-z_]+|error\.[a-z_]+)"`, ""},
		{"*.go", `UserError\("([a-z_]+)"\)`, "error."},
		{"../store/*.go", `(?:UserError\(|ImportError\{\w+, )"([a-z_]+)"`, "error."},
		{"../store/*.go", `\ba, "([a-z]+\.[a-z_]+)"|"(login(?:\.failed)?)", ""`, "event."},
		{"../access/access.go", `Reason\w+\s+= "([a-z_]+)"`, "reason."},
	} {
		paths, _ := filepath.Glob(src.glob)
		found := 0
		for _, path := range paths {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range regexp.MustCompile(src.pattern).FindAllStringSubmatch(string(b), -1) {
				used[src.prefix+strings.Join(m[1:], "")] = true
				found++
			}
		}
		if found == 0 {
			t.Errorf("nothing matches %s in %s", src.pattern, src.glob)
		}
	}
	for _, r := range store.Roles {
		used["role."+string(r)], used["role_about."+string(r)] = true, true
	}
	for _, l := range i18n.Languages {
		used["language."+l] = true
	}
	for _, k := range strings.Fields(`weekday.1 weekday.2 weekday.3 weekday.4 weekday.5 weekday.6 weekday.7
		method.certificate method.mac history.accepted history.denied history.observed`) {
		used[k] = true
	}
	for key := range used {
		if _, err := texts.T("ru", key); err != nil {
			t.Error(err)
		}
	}
	for key := range texts["ru"] {
		if !used[key] {
			t.Errorf("text %q is not used", key)
		}
	}
	// Подстановки в переводах должны совпадать.
	verbs := regexp.MustCompile(`%[a-z]`)
	for key, ru := range texts["ru"] {
		if a, b := verbs.FindAllString(ru, -1), verbs.FindAllString(texts["en"][key], -1); strings.Join(a, "") != strings.Join(b, "") {
			t.Errorf("%s: %v and %v", key, a, b)
		}
	}
}
