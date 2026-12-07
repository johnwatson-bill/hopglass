package i18n

import (
	"sync"
	"testing"
)

func TestNormalizeMode(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{in: "auto", want: ModeAuto},
		{in: "ru", want: ModeRU},
		{in: "en", want: ModeEN},
		{in: "  RU  ", want: ModeRU},
		{in: "En", want: ModeEN},
		{in: "AUTO", want: ModeAuto},
		{in: "", want: ModeAuto},
		{in: "   ", want: ModeAuto},
		{in: "de", want: ModeAuto},
		{in: "ru-RU", want: ModeAuto},
	}
	for _, tc := range cases {
		if got := NormalizeMode(tc.in); got != tc.want {
			t.Errorf("NormalizeMode(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestParseLocaleTag(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{in: "ru", want: LangRU},
		{in: "ru-RU", want: LangRU},
		{in: "ru_RU.UTF-8", want: LangRU},
		{in: "RU-BY", want: LangRU},
		{in: "ru@euro", want: LangRU},
		{in: "en", want: LangEN},
		{in: "en-US", want: LangEN},
		{in: "en_GB.UTF-8", want: LangEN},
		{in: "de-DE", want: LangEN},
		{in: "fr_FR", want: LangEN},
		{in: "uk-UA", want: LangEN},
		{in: "run", want: LangEN}, // must NOT match "ru" prefix of a 3-letter code
		{in: "", want: ""},
		{in: "   ", want: ""},
		{in: "C", want: ""},
		{in: "POSIX", want: ""},
		{in: "C.UTF-8", want: ""},
		{in: "x", want: ""},
		{in: "abcd", want: ""},
		{in: "12", want: ""},
		{in: "r1-RU", want: ""},
		{in: ".UTF-8", want: ""},
	}
	for _, tc := range cases {
		if got := ParseLocaleTag(tc.in); got != tc.want {
			t.Errorf("ParseLocaleTag(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestParseAppleLanguages(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "ru_first_multiline",
			raw:  "(\n    \"ru-RU\",\n    \"en-US\"\n)\n",
			want: LangRU,
		},
		{
			name: "en_first_multiline",
			raw:  "(\n    \"en-US\",\n    \"ru-RU\"\n)\n",
			want: LangEN,
		},
		{
			name: "unquoted_tokens",
			raw:  "(\n    ru,\n    en\n)\n",
			want: LangRU,
		},
		{
			name: "single_de",
			raw:  "(\"de-DE\")",
			want: LangEN,
		},
		{
			name: "empty_list",
			raw:  "(\n)\n",
			want: "",
		},
		{
			name: "empty_string",
			raw:  "",
			want: "",
		},
		{
			name: "corrupt_error_message",
			raw:  "2026-12-07 defaults[123]: The domain/default pair of (kCFPreferencesAnyApplication, AppleLanguages) does not exist",
			want: "",
		},
		{
			name: "skip_invalid_first_token_to_ru",
			raw:  "(\"invalid\", \"12\", \"ru-RU\")",
			want: LangRU,
		},
	}
	for _, tc := range cases {
		if got := ParseAppleLanguages(tc.raw); got != tc.want {
			t.Errorf("%s: ParseAppleLanguages(%q) = %q, want %q", tc.name, tc.raw, got, tc.want)
		}
	}
}

func TestDetectEnvLang(t *testing.T) {
	makeEnv := func(kv map[string]string) func(string) string {
		return func(k string) string { return kv[k] }
	}
	if got := DetectEnvLang(makeEnv(map[string]string{"LC_ALL": "ru_RU.UTF-8", "LANG": "en_US.UTF-8"})); got != LangRU {
		t.Fatalf("LC_ALL priority failed: got %q, want %q", got, LangRU)
	}
	if got := DetectEnvLang(makeEnv(map[string]string{"LC_ALL": "C.UTF-8", "LC_MESSAGES": "ru_RU.UTF-8", "LANG": "en_US.UTF-8"})); got != LangRU {
		t.Fatalf("LC_MESSAGES fallback after C.UTF-8 failed: got %q, want %q", got, LangRU)
	}
	if got := DetectEnvLang(makeEnv(map[string]string{"LANG": "en_US.UTF-8"})); got != LangEN {
		t.Fatalf("LANG fallback failed: got %q, want %q", got, LangEN)
	}
	if got := DetectEnvLang(makeEnv(map[string]string{"LC_ALL": "", "LC_MESSAGES": "POSIX", "LANG": "C"})); got != "" {
		t.Fatalf("all C/POSIX/empty should return empty, got %q", got)
	}
	if got := DetectEnvLang(nil); got != "" {
		t.Fatalf("nil getenv should return empty, got %q", got)
	}
}

func TestResolveWindowsLang(t *testing.T) {
	emptyEnv := func(string) string { return "" }
	ruEnv := func(k string) string {
		if k == "LANG" {
			return "ru_RU.UTF-8"
		}
		return ""
	}
	// Primary UI language Russian (0x0419 = ru-RU, 0x0819 = ru-MD)
	if got := resolveWindowsLang(0x0419, "en-US", emptyEnv); got != LangRU {
		t.Errorf("0x0419 = %q, want %q", got, LangRU)
	}
	if got := resolveWindowsLang(0x0819, "en-US", emptyEnv); got != LangRU {
		t.Errorf("0x0819 = %q, want %q", got, LangRU)
	}
	// Primary UI language English (0x0409 = en-US)
	if got := resolveWindowsLang(0x0409, "ru-RU", emptyEnv); got != LangEN {
		t.Errorf("0x0409 = %q, want %q", got, LangEN)
	}
	// UI language unavailable (0) -> fallback to localeName
	if got := resolveWindowsLang(0, "ru-RU", emptyEnv); got != LangRU {
		t.Errorf("fallback localeName ru-RU = %q, want %q", got, LangRU)
	}
	if got := resolveWindowsLang(0, "de-DE", emptyEnv); got != LangEN {
		t.Errorf("fallback localeName de-DE = %q, want %q", got, LangEN)
	}
	// Both unavailable -> fallback to env
	if got := resolveWindowsLang(0, "", ruEnv); got != LangRU {
		t.Errorf("fallback env ru = %q, want %q", got, LangRU)
	}
	// Everything empty -> default English
	if got := resolveWindowsLang(0, "", emptyEnv); got != LangEN {
		t.Errorf("all empty = %q, want %q", got, LangEN)
	}
}

func TestModeSwitchingAndTranslation(t *testing.T) {
	origSys := SystemLang()
	origMode := Mode()
	t.Cleanup(func() {
		setSystemLangForTest(origSys)
		SetMode(origMode)
	})

	// System language = RU
	setSystemLangForTest(LangRU)
	SetMode(ModeAuto)
	if Mode() != ModeAuto || Current() != LangRU || IsEnglish() {
		t.Fatalf("auto+ru state wrong: mode=%q cur=%q isEN=%v", Mode(), Current(), IsEnglish())
	}
	if got := T("Сеть", "Network"); got != "Сеть" {
		t.Fatalf("T in ru = %q, want %q", got, "Сеть")
	}
	if got := Tf("Хоп %d: %s", "Hop %d: %s", 2, "ok"); got != "Хоп 2: ok" {
		t.Fatalf("Tf in ru = %q, want %q", got, "Хоп 2: ok")
	}

	// Switch to EN
	SetMode(ModeEN)
	if Mode() != ModeEN || Current() != LangEN || !IsEnglish() {
		t.Fatalf("en state wrong: mode=%q cur=%q isEN=%v", Mode(), Current(), IsEnglish())
	}
	if got := T("Сеть", "Network"); got != "Network" {
		t.Fatalf("T in en = %q, want %q", got, "Network")
	}
	if got := Tf("Хоп %d: %s", "Hop %d: %s", 2, "ok"); got != "Hop 2: ok" {
		t.Fatalf("Tf in en = %q, want %q", got, "Hop 2: ok")
	}

	// Invalid mode falls back to auto (which resolves to SystemLang = RU)
	SetMode("fr")
	if Mode() != ModeAuto || Current() != LangRU {
		t.Fatalf("invalid mode should reset to auto(ru), got mode=%q cur=%q", Mode(), Current())
	}

	// System language = EN, repeated switches
	setSystemLangForTest(LangEN)
	SetMode(ModeAuto)
	if Current() != LangEN || !IsEnglish() {
		t.Fatalf("auto+en state wrong: cur=%q isEN=%v", Current(), IsEnglish())
	}
	SetMode(ModeRU)
	if Current() != LangRU || IsEnglish() {
		t.Fatalf("forced ru on en OS failed: cur=%q isEN=%v", Current(), IsEnglish())
	}
	SetMode(ModeEN)
	if Current() != LangEN {
		t.Fatalf("second switch to en failed: cur=%q", Current())
	}
	SetMode(ModeAuto)
	if Current() != LangEN {
		t.Fatalf("return to auto(en) failed: cur=%q", Current())
	}
}

func TestConcurrentAccessNoRace(t *testing.T) {
	origSys := SystemLang()
	origMode := Mode()
	t.Cleanup(func() {
		setSystemLangForTest(origSys)
		SetMode(origMode)
	})

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			modes := []string{ModeAuto, ModeRU, ModeEN, "bad"}
			for j := 0; j < 200; j++ {
				if id%2 == 0 {
					SetMode(modes[j%len(modes)])
				}
				got := T("Привет", "Hello")
				if got != "Привет" && got != "Hello" {
					t.Errorf("unexpected T result: %q", got)
				}
				cur := Current()
				if cur != LangRU && cur != LangEN {
					t.Errorf("unexpected Current: %q", cur)
				}
			}
		}(i)
	}
	wg.Wait()
}
