package config

import "strings"

// parse is Parse with a placeholder auth key when the test sets no
// credentials, so tests about other settings pass validation.
func parse(args []string, getenv func(string) string) (Config, error) {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	for _, a := range args {
		name := strings.TrimLeft(strings.SplitN(a, "=", 2)[0], "-")
		if name == "auth-key" || name == "client-id" {
			return Parse(args, getenv)
		}
	}
	if getenv("TS_AUTHKEY") != "" || getenv("TS_CLIENT_ID") != "" {
		return Parse(args, getenv)
	}
	return Parse(args, func(k string) string {
		if k == "TS_AUTHKEY" {
			return "tskey-auth-test"
		}
		return getenv(k)
	})
}
