package config

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"time"

	"gopkg.in/yaml.v3"
)

// durationPattern is the unit-string duration grammar: exactly one
// non-negative integer and one lowercase unit, with no fractions, compound
// values, signs, or whitespace. Go's time.ParseDuration is deliberately not
// used: it accepts compounds and fractions and has no day unit.
var durationPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)(ms|s|m|h|d)$`)

var durationUnits = map[string]time.Duration{
	"ms": time.Millisecond,
	"s":  time.Second,
	"m":  time.Minute,
	"h":  time.Hour,
	"d":  24 * time.Hour,
}

// ParseDuration parses a unit-string duration such as 500ms, 5s, 10m, 1h, or 7d.
// A day is exactly 24 hours. The error never echoes the input.
func ParseDuration(value string) (time.Duration, error) {
	match := durationPattern.FindStringSubmatch(value)
	if match == nil {
		return 0, errors.New("duration must be one non-negative integer followed by ms, s, m, h, or d (for example 30s)")
	}
	unit := durationUnits[match[2]]
	n, err := strconv.ParseInt(match[1], 10, 64)
	if err != nil || n > math.MaxInt64/int64(unit) {
		return 0, errors.New("duration is too large")
	}
	return time.Duration(n) * unit, nil
}

// Duration is a configuration value written as a unit-string duration string.
// Bare numbers and every other YAML type are rejected.
type Duration time.Duration

func (d *Duration) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode || node.ShortTag() != "!!str" {
		return &yaml.TypeError{Errors: []string{fmt.Sprintf("line %d: duration must be a string such as 5s", node.Line)}}
	}
	parsed, err := ParseDuration(node.Value)
	if err != nil {
		return &yaml.TypeError{Errors: []string{fmt.Sprintf("line %d: %v", node.Line, err)}}
	}
	*d = Duration(parsed)
	return nil
}
