package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
)

// Exit codes of tsdnsproxy validate.
const (
	validateOK      = 0
	validateInvalid = 1
	validateUsage   = 2
)

type validateError struct {
	File string `json:"file"`
	grants.Problem
}

type validateReport struct {
	Valid  bool            `json:"valid"`
	Rules  int             `json:"rules"`
	Errors []validateError `json:"errors"`
}

// runValidate implements "tsdnsproxy validate". It needs no credentials and
// never joins the tailnet.
func runValidate(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	capDefault := getenv("TSDNSPROXY_CAP_NAME")
	if capDefault == "" {
		capDefault = grants.DefaultCapName
	}
	fs := flag.NewFlagSet("tsdnsproxy validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	capName := fs.String("cap-name", capDefault, "capability name for DNS grants")
	asJSON := fs.Bool("json", false, "write the result as JSON")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: tsdnsproxy validate [-cap-name name] [-json] file... (- reads stdin)")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return validateUsage
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return validateUsage
	}
	parser, err := grants.NewParserWithName(*capName)
	if err != nil {
		fmt.Fprintf(stderr, "cap-name: %v\n", err)
		return validateUsage
	}

	report := validateReport{Errors: []validateError{}}
	for _, file := range fs.Args() {
		var data []byte
		if file == "-" {
			data, err = io.ReadAll(stdin)
		} else {
			data, err = os.ReadFile(file)
		}
		if err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", file, err)
			return validateUsage
		}
		n, problems, err := parser.ValidateDocument(data)
		if err != nil {
			problems = []grants.Problem{{Error: "parse: " + err.Error()}}
		}
		report.Rules += n
		for _, p := range problems {
			report.Errors = append(report.Errors, validateError{File: file, Problem: p})
		}
	}
	report.Valid = len(report.Errors) == 0

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintln(stderr, err)
			return validateUsage
		}
	} else {
		for _, e := range report.Errors {
			fmt.Fprintf(stderr, "%s: %s\n", e.File, e.String())
		}
		if report.Valid {
			fmt.Fprintf(stdout, "ok: %d rules valid\n", report.Rules)
		} else {
			fmt.Fprintf(stderr, "%d problems in %d rules\n", len(report.Errors), report.Rules)
		}
	}
	if !report.Valid {
		return validateInvalid
	}
	return validateOK
}
