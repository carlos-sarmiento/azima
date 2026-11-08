package config

import (
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestParseDurationGrammar(t *testing.T) {
	for value, want := range map[string]time.Duration{
		"0s":    0,
		"0ms":   0,
		"500ms": 500 * time.Millisecond,
		"5s":    5 * time.Second,
		"10m":   10 * time.Minute,
		"48h":   48 * time.Hour,
		"14d":   14 * 24 * time.Hour,
	} {
		got, err := ParseDuration(value)
		if err != nil || got != want {
			t.Fatalf("%q gave %s, %v; want %s", value, got, err, want)
		}
	}
	for _, value := range []string{"", "5", "05s", "-1s", "+1s", "1.5s", "1h30m", " 5s", "5s ", "5 s", "5S", "5sec", "1us", "1ns", "1w", "s", "5s\n", "99999999999999999999d", "106752d"} {
		if got, err := ParseDuration(value); err == nil {
			t.Fatalf("%q accepted as %s", value, got)
		} else if len(value) > 2 && strings.Contains(err.Error(), value) {
			t.Fatalf("error echoes the value: %v", err)
		}
	}
}

func TestDurationYAMLRejectsNonStrings(t *testing.T) {
	var ok struct {
		Timeout Duration `yaml:"timeout"`
	}
	if err := yaml.Unmarshal([]byte("timeout: 5s\n"), &ok); err != nil || time.Duration(ok.Timeout) != 5*time.Second {
		t.Fatal("5s rejected", err)
	}
	for _, doc := range []string{"timeout: 5\n", "timeout: 1.5\n", "timeout: true\n", "timeout: [5s]\n", "timeout: !!str 5\n", "timeout: 1h30m\n"} {
		var v struct {
			Timeout Duration `yaml:"timeout"`
		}
		if err := yaml.Unmarshal([]byte(doc), &v); err == nil {
			t.Fatalf("%q accepted", doc)
		}
	}
}
