package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func writeResolv(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestHostDNSFromResolvConf(t *testing.T) {
	path := writeResolv(t, "# local\nsearch example.internal\nnameserver 10.0.0.53\nnameserver\t2001:db8::53\noptions ndots:5\n")
	got, err := hostOrOverrideDNS("", path)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"direct://10.0.0.53:53", "direct://[2001:db8::53]:53"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("servers %v, want %v", got, want)
	}
}

func TestHostDNSFailsWithoutNameservers(t *testing.T) {
	for name, path := range map[string]string{
		"empty":    writeResolv(t, ""),
		"comments": writeResolv(t, "# nameserver 10.0.0.53\nsearch example.internal\n"),
		"missing":  filepath.Join(t.TempDir(), "absent"),
	} {
		if got, err := hostOrOverrideDNS("", path); err == nil || !strings.Contains(err.Error(), "-override-dns") {
			t.Errorf("%s: servers %v err %v, want an error naming -override-dns", name, got, err)
		}
	}
}

func TestOverrideDNS(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent")
	got, err := hostOrOverrideDNS(" 10.0.0.53:53, ,192.0.2.53:53", missing)
	if err != nil || !reflect.DeepEqual(got, []string{"10.0.0.53:53", "192.0.2.53:53"}) {
		t.Fatalf("servers %v err %v", got, err)
	}
	if _, err := hostOrOverrideDNS(" , ", missing); err == nil {
		t.Fatal("an override with no servers was accepted")
	}
}
