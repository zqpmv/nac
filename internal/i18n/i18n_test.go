package i18n

import "testing"

func TestLoad(t *testing.T) {
	if _, err := Load(); err != nil {
		t.Fatal(err)
	}
}

func TestCheckFindsMissingText(t *testing.T) {
	c := Catalog{"en": {"a": "A", "b": "B"}, "ru": {"a": "А"}}
	if c.check() == nil {
		t.Fatal("missing translation accepted")
	}
}

func TestMatch(t *testing.T) {
	for header, want := range map[string]string{
		"":                          "en",
		"ru-RU,ru;q=0.9,en;q=0.8":   "ru",
		"en-US,en;q=0.9,ru;q=0.8":   "en",
		"he-IL,he;q=0.9,ru;q=0.5":   "ru",
		"de":                        "en",
		"ru;q=0,en;q=0.1":           "en",
		"ru;q=broken, en-GB;q=0.3 ": "en",
	} {
		if got := Match(header); got != want {
			t.Errorf("%q: got %s, want %s", header, got, want)
		}
	}
}
