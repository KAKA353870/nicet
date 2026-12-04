package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestNormalizeDomain(t *testing.T) {
	cases := map[string]string{
		"https://x.com/":            "x.com",
		"X.COM":                     "x.com",
		"https://WWW.Threads.com/a": "threads.com",
		"喵.tw":                      "xn--i2r.tw",
		"https://xn--i2r.tw/":       "xn--i2r.tw",
		"http://bücher.de:8080/x":   "xn--bcher-kva.de",
		"example.com.":              "example.com",
		"":                          "",
	}
	for input, expected := range cases {
		if got := normalizeDomain(input); got != expected {
			t.Errorf("normalizeDomain(%q) = %q, want %q", input, got, expected)
		}
	}
}

func TestDomainCandidatesStopBeforeTopLevelDomain(t *testing.T) {
	got := domainCandidates("a.m.threads.com")
	expected := []string{"a.m.threads.com", "m.threads.com", "threads.com"}
	if len(got) != len(expected) {
		t.Fatalf("expected %#v, got %#v", expected, got)
	}
	for i := range expected {
		if got[i] != expected[i] {
			t.Fatalf("expected %#v, got %#v", expected, got)
		}
	}
}

func writeTestLists(t *testing.T, blacklist string, whitelist string) *siteChecker {
	t.Helper()
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		t.Fatalf("create data directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "blacklist.json"), []byte(blacklist), 0644); err != nil {
		t.Fatalf("write blacklist: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "whitelist.json"), []byte(whitelist), 0644); err != nil {
		t.Fatalf("write whitelist: %v", err)
	}
	checker := newSiteChecker(root)
	if err := checker.loadListsFromDisk(); err != nil {
		t.Fatalf("load lists: %v", err)
	}
	return checker
}

func TestListEntriesWrittenAsURLsOrUnicodeStillMatch(t *testing.T) {
	// 這是 repo 原本名單的寫法：雜湊索引是用完整網址或中文算的，正規化後仍要生效。
	checker := writeTestLists(t,
		`{"140577": ["https://x.com/"]}`,
		`{"51905": "喵.tw"}`)

	if known, allowed, _ := checker.CheckKnown("https://x.com/home"); !known || allowed {
		t.Fatalf("expected x.com to be blacklisted, got known=%v allowed=%v", known, allowed)
	}
	if known, allowed, _ := checker.CheckKnown("https://xn--i2r.tw/"); !known || !allowed {
		t.Fatalf("expected the punycode host of 喵.tw to be whitelisted, got known=%v allowed=%v", known, allowed)
	}
}

func TestBlacklistAppliesToSubdomainsButWhitelistDoesNot(t *testing.T) {
	checker := writeTestLists(t,
		`{"76377": ["threads.com"]}`,
		`{"55936": "mail.google.com"}`)

	for _, target := range []string{"https://m.threads.com/", "https://WWW.THREADS.COM/"} {
		if known, allowed, _ := checker.CheckKnown(target); !known || allowed {
			t.Errorf("expected %s to be blacklisted, got known=%v allowed=%v", target, known, allowed)
		}
	}
	if known, _, _ := checker.CheckKnown("https://evil.mail.google.com/"); known {
		t.Error("expected whitelist to require an exact domain match")
	}
	if known, allowed, _ := checker.CheckKnown("https://MAIL.google.com/"); !known || !allowed {
		t.Errorf("expected whitelist match to ignore case, got known=%v allowed=%v", known, allowed)
	}
}

func TestRepositoryListsAreNormalized(t *testing.T) {
	// data/ 內的名單應該已經是正規化後的形式（索引 = 正規化網域的雜湊）。
	for _, name := range []string{"blacklist.json", "whitelist.json"} {
		contents, err := os.ReadFile(filepath.Join("data", name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(contents, &raw); err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for key, value := range raw {
			var entries []string
			if err := json.Unmarshal(value, &entries); err != nil {
				var entry string
				if err := json.Unmarshal(value, &entry); err != nil {
					t.Fatalf("%s: invalid entry for key %s", name, key)
				}
				entries = []string{entry}
			}
			for _, entry := range entries {
				domain := normalizeDomain(entry)
				if domain != entry || domainHashKey(domain) != key {
					t.Errorf("%s: entry %q under key %s should be %q under key %s", name, entry, key, domain, domainHashKey(domain))
				}
			}
		}
	}
}
