package config

import (
	"errors"
	"flag"
	"strings"
	"testing"
)

func TestHelpFlags(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want error
	}{
		{[]string{"-help"}, ErrHelp},
		{[]string{"--help"}, ErrHelp},
		{[]string{"-h"}, ErrHelp},
		{[]string{"-hostname", "dns", "-help-all"}, ErrHelpAll},
		{[]string{"-hostname", "help"}, nil},
	} {
		_, err := parse(tc.args, nil)
		if tc.want == nil {
			if err != nil {
				t.Errorf("%q: %v", tc.args, err)
			}
			continue
		}
		if !errors.Is(err, tc.want) {
			t.Errorf("%q: %v, want %v", tc.args, err, tc.want)
		}
	}
}

func TestUsageHidesAdvancedFlags(t *testing.T) {
	var short, long strings.Builder
	Usage(&short, false)
	Usage(&long, true)
	fs, _ := flagSetWithEnv(func(string) string { return "" })
	fs.VisitAll(func(f *flag.Flag) {
		line := "\n  -" + f.Name + " "
		bare := "\n  -" + f.Name + "\n"
		inShort := strings.Contains(short.String(), line) || strings.Contains(short.String(), bare)
		inLong := strings.Contains(long.String(), line) || strings.Contains(long.String(), bare)
		if !inLong {
			t.Errorf("-help-all is missing -%s", f.Name)
		}
		if inShort == advancedFlags[f.Name] {
			t.Errorf("-%s: in -help = %v, advanced = %v", f.Name, inShort, advancedFlags[f.Name])
		}
	})
	for name := range advancedFlags {
		if fs.Lookup(name) == nil {
			t.Errorf("advanced flag -%s does not exist", name)
		}
	}
	if !strings.Contains(short.String(), "-help-all") {
		t.Error("-help does not point to -help-all")
	}
}
