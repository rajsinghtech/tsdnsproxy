package ui

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

var sourceLabels = []struct{ source, label string }{
	{"grant", "grant"},
	{"rules", "rules file"},
	{"default", "default grant"},
}

func ruleSummary(rules []Rule) string {
	if len(rules) == 0 {
		return "no rules"
	}
	counts := map[string]int{}
	for _, r := range rules {
		counts[r.Source]++
	}
	var parts []string
	for _, l := range sourceLabels {
		if n := counts[l.source]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d from %s", n, l.label))
			delete(counts, l.source)
		}
	}
	for _, src := range slices.Sorted(maps.Keys(counts)) {
		parts = append(parts, fmt.Sprintf("%d from %s", counts[src], src))
	}
	total := plural(len(rules), "rule")
	if len(parts) == 1 {
		return total + strings.TrimPrefix(parts[0], fmt.Sprint(len(rules)))
	}
	return total + ": " + strings.Join(parts, ", ")
}

func plural(n int, word string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", word)
	}
	return fmt.Sprintf("%d %ss", n, word)
}
