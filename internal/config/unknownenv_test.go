package config

import (
	"slices"
	"testing"
)

func TestUnknownEnv(t *testing.T) {
	var environ []string
	for _, row := range readmeFlagTable(t) {
		environ = append(environ, row.env+"=x")
	}
	environ = append(environ, "HOME=/", "TSDNSPROXY_SERVICE=x",
		"TSDNSPROXY_SERVICE_HOST=x", "TSDNSPROXY_PORT=x", "TSDNSPROXY_A_B_HEADLESS_SERVICE_HOST=x",
		"TSDNSPROXY_A_SERVICE_PORT=x", "TSDNSPROXY_A_SERVICE_PORT_HEALTH=x", "TSDNSPROXY_A_PORT=x",
		"TSDNSPROXY_A_PORT_8080_TCP=x", "TSDNSPROXY_A_PORT_8080_TCP_ADDR=x")
	if got := UnknownEnv(environ); len(got) != 0 {
		t.Fatalf("known variables reported: %v", got)
	}
	got := UnknownEnv(append(environ, "TSDNSPROXY_UNMATCHD=refuse", "TSDNSPROXY_FOO="))
	if !slices.Equal(got, []string{"TSDNSPROXY_FOO", "TSDNSPROXY_UNMATCHD"}) {
		t.Fatalf("unknown = %v", got)
	}
	if UnknownEnvError(nil) != nil || UnknownEnvError(got) == nil {
		t.Fatal("UnknownEnvError")
	}
}
