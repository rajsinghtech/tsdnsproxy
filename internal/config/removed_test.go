package config

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestRemovedFlagsNameTheirReplacement(t *testing.T) {
	for _, r := range removedSettings {
		if r.Flag == "" {
			continue
		}
		want := "-" + r.Flag + " was removed in v1.2.1; " + r.FlagHint
		for _, arg := range []string{"-" + r.Flag, "--" + r.Flag + "=x"} {
			if _, err := parse([]string{arg}, nil); err == nil || err.Error() != want {
				t.Errorf("%s: %v, want %q", arg, err, want)
			}
		}
	}
}

func TestEveryRemovedEnvStopsStartup(t *testing.T) {
	for _, r := range removedSettings {
		t.Run(r.Env, func(t *testing.T) {
			_, err := parse(nil, func(k string) string {
				if k == r.Env {
					return "1"
				}
				return ""
			})
			want := r.Env + " was removed in v1.2.1; " + r.EnvHint
			if err == nil || err.Error() != want {
				t.Fatalf("%v, want %q", err, want)
			}
		})
	}
	_, err := parse(nil, func(k string) string {
		if k == "TSDNSPROXY_SERVICE" {
			return "svc:dns"
		}
		return ""
	})
	if err == nil || err.Error() != "TSDNSPROXY_SERVICE was removed in v1.2.1; use svc:<name> in TSDNSPROXY_LISTEN_ADDRS" {
		t.Fatalf("service: %v", err)
	}
	set := map[string]string{"TSDNSPROXY_UI_CAP": "example.com/cap/dns-ui", "TSDNSPROXY_RULES_ONLY": "true"}
	_, err = parse(nil, func(k string) string { return set[k] })
	if err == nil || !strings.Contains(err.Error(), "TSDNSPROXY_UI_CAP") || !strings.Contains(err.Error(), "TSDNSPROXY_RULES_ONLY") {
		t.Fatalf("every removed variable should be reported at once: %v", err)
	}
}

func TestRemovedSettingsAreGone(t *testing.T) {
	fs, _ := flagSetWithEnv(func(string) string { return "" })
	removedEnvs := map[string]bool{}
	for _, r := range removedSettings {
		removedEnvs[r.Env] = true
		if r.Flag != "" && fs.Lookup(r.Flag) != nil {
			t.Errorf("-%s is listed as removed but still registered", r.Flag)
		}
		if r.EnvHint == "" || (r.Flag != "" && r.FlagHint == "") {
			t.Errorf("%s has no replacement text", r.Env)
		}
	}
	for _, row := range readmeFlagTable(t) {
		if removedEnvs[row.env] {
			t.Errorf("%s is removed but still feeds -%s", row.env, row.flag)
		}
	}
	if len(removedSettings) != 23 {
		t.Errorf("%d removed settings, want 23", len(removedSettings))
	}
}

// TestImageAndExamplesSetNoRemovedEnv keeps the Dockerfile and the k8s
// examples from setting a variable that would stop the new image.
func TestImageAndExamplesSetNoRemovedEnv(t *testing.T) {
	files, err := filepath.Glob("../../k8s/*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, "../../Dockerfile")
	nameRE := regexp.MustCompile(`TSDNSPROXY_[A-Z0-9_]+`)
	removedEnvs := map[string]bool{}
	for _, r := range removedSettings {
		removedEnvs[r.Env] = true
	}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range nameRE.FindAllString(string(data), -1) {
			if removedEnvs[name] {
				t.Errorf("%s sets removed %s", file, name)
			}
		}
	}
}
