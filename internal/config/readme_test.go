package config

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// readmeRow is one line of the README configuration table.
type readmeRow struct {
	flag, env, def string
}

var readmeRowRE = regexp.MustCompile("^\\| `-([a-z0-9-]+)` \\| `([A-Z0-9_]+)` \\| (.+) \\|$")

func readmeFlagTable(t *testing.T) []readmeRow {
	t.Helper()
	data, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	var rows []readmeRow
	for _, line := range strings.Split(string(data), "\n") {
		if m := readmeRowRE.FindStringSubmatch(line); m != nil {
			rows = append(rows, readmeRow{flag: m[1], env: m[2], def: m[3]})
		}
	}
	if len(rows) == 0 {
		t.Fatal("no flag table in README.md")
	}
	return rows
}

// flagSetWithEnv registers every flag with getenv supplying the defaults.
func flagSetWithEnv(getenv func(string) string) (*flag.FlagSet, *envParser) {
	var cfg Config
	var raw rawFlags
	fs := flag.NewFlagSet("tsdnsproxy", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	env := &envParser{getenv: getenv, errs: map[string]error{}}
	registerFlags(fs, &cfg, &raw, getenv, env)
	return fs, env
}

func TestReadmeFlagTableMatchesFlags(t *testing.T) {
	rows := readmeFlagTable(t)
	fs, _ := flagSetWithEnv(func(string) string { return "" })

	documented := map[string]readmeRow{}
	for _, row := range rows {
		if _, dup := documented[row.flag]; dup {
			t.Errorf("README lists -%s twice", row.flag)
		}
		documented[row.flag] = row
		if fs.Lookup(row.flag) == nil {
			t.Errorf("README lists -%s, which is not a flag", row.flag)
		}
	}
	fs.VisitAll(func(f *flag.Flag) {
		if _, ok := documented[f.Name]; !ok {
			t.Errorf("-%s is missing from the README flag table", f.Name)
		}
	})

	for _, row := range rows {
		f := fs.Lookup(row.flag)
		if f == nil {
			continue
		}
		// The environment variable in the row must feed this flag.
		const sentinel = "readme-sentinel"
		withEnv, env := flagSetWithEnv(func(k string) string {
			if k == row.env {
				return sentinel
			}
			return ""
		})
		if _, bad := env.errs[row.flag]; !bad && withEnv.Lookup(row.flag).DefValue != sentinel {
			t.Errorf("-%s: %s does not set it", row.flag, row.env)
		}

		// A literal default in backticks must match the flag default.
		def := row.def
		switch {
		case def == "empty" || strings.HasPrefix(def, "empty,"):
			if f.DefValue != "" {
				t.Errorf("-%s: README default is empty, flag default is %q", row.flag, f.DefValue)
			}
		case strings.HasPrefix(def, "`"):
			want := strings.Trim(strings.Fields(def)[0], "`")
			if !sameDefault(want, f.DefValue) {
				t.Errorf("-%s: README default %q, flag default %q", row.flag, want, f.DefValue)
			}
		}
	}
}

// sameDefault compares a README default with a flag default, treating
// durations written differently ("5m" and "5m0s") as equal.
func sameDefault(readme, flagDefault string) bool {
	if readme == flagDefault {
		return true
	}
	a, errA := time.ParseDuration(readme)
	b, errB := time.ParseDuration(flagDefault)
	return errA == nil && errB == nil && a == b
}

// TestK8sExamplesUseDocumentedEnv checks every TS_ and TSDNSPROXY_ variable
// in the Kubernetes examples against the README flag table.
func TestK8sExamplesUseDocumentedEnv(t *testing.T) {
	known := map[string]bool{}
	for _, row := range readmeFlagTable(t) {
		known[row.env] = true
	}
	files, err := filepath.Glob("../../k8s/*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatalf("k8s examples: %v %v", files, err)
	}
	nameRE := regexp.MustCompile(`^\s*- name: ((?:TS|TSDNSPROXY)_[A-Z0-9_]+)\s*$`)
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			if m := nameRE.FindStringSubmatch(line); m != nil && !known[m[1]] {
				t.Errorf("%s sets %s, which no flag reads", file, m[1])
			}
		}
	}
}

// TestReadmeAdvancedTable checks that the README Advanced table lists exactly
// the flags -help leaves out.
func TestReadmeAdvancedTable(t *testing.T) {
	data, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, after, ok := strings.Cut(string(data), "\n### Advanced flags\n")
	if !ok {
		t.Fatal("README has no Advanced flags section")
	}
	section, _, _ := strings.Cut(after, "\n## ")
	listed := map[string]bool{}
	for _, line := range strings.Split(section, "\n") {
		if m := readmeRowRE.FindStringSubmatch(line); m != nil {
			listed[m[1]] = true
		}
	}
	for name := range advancedFlags {
		if !listed[name] {
			t.Errorf("-%s is advanced but not in the README Advanced table", name)
		}
	}
	for name := range listed {
		if !advancedFlags[name] {
			t.Errorf("-%s is in the README Advanced table but shown by -help", name)
		}
	}
}

// removedNames are the spellings of removed flags and environment variables
// that docs might use. Only CHANGELOG.md may mention them.
func removedNames() []string {
	var out []string
	for _, r := range removedSettings {
		if r.Flag != "" {
			out = append(out, "`-"+r.Flag+"`", "`-"+r.Flag+" ", "`-"+r.Flag+"=")
		}
		out = append(out, r.Env)
	}
	return out
}

func TestDocsUseCurrentNames(t *testing.T) {
	files := []string{"../../README.md", "../../example-acl.json"}
	for _, glob := range []string{"../../docs/*.md", "../../docs/*/*.md", "../../k8s/*.yaml"} {
		matches, err := filepath.Glob(glob)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, matches...)
	}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range removedNames() {
			if strings.Contains(string(data), name) {
				t.Errorf("%s mentions removed %s", file, strings.Trim(name, " `"))
			}
		}
	}
}
