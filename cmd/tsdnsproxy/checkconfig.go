package main

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"github.com/rajsinghtech/tsdnsproxy/internal/backend"
	"github.com/rajsinghtech/tsdnsproxy/internal/config"
	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
)

// checkUnknownEnv warns about unknown TSDNSPROXY_ variables, or returns an
// error when mode is reject.
func checkUnknownEnv(mode string, environ []string) error {
	unknown := config.UnknownEnv(environ)
	if mode == config.UnknownEnvReject {
		return config.UnknownEnvError(unknown)
	}
	for _, name := range unknown {
		slog.Warn("unknown environment variable", "name", name)
	}
	return nil
}

// runCheckConfig implements "tsdnsproxy check-config": it validates flags,
// environment and the rules file without starting the proxy.
func runCheckConfig(args []string, getenv func(string) string, environ []string, stdout, stderr io.Writer) int {
	cfg, err := config.Parse(args, getenv)
	if errors.Is(err, config.ErrHelp) || errors.Is(err, config.ErrHelpAll) {
		config.Usage(stdout, errors.Is(err, config.ErrHelpAll))
		return 0
	}
	err = errors.Join(err, checkUnknownEnv(config.UnknownEnvReject, environ))
	if err == nil && cfg.RulesFile != "" {
		_, err = grants.OpenRulesFile(cfg.RulesFile)
	}
	if err == nil && strings.TrimSpace(cfg.OverrideDNS) != "" {
		var servers []string
		servers, err = hostOrOverrideDNS(cfg.OverrideDNS, resolvConfPath)
		for _, server := range servers {
			if _, perr := backend.ParseEndpoint(server, backend.DialTailnet); perr != nil {
				err = fmt.Errorf("override-dns: %w", perr)
				break
			}
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintln(stdout, "ok: configuration valid")
	return 0
}
