package e2e

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Proxy is one tsdnsproxy container on the host network.
type Proxy struct {
	t        *testing.T
	Name     string
	Host     string // tailnet hostname
	HTTPAddr string // 127.0.0.1:port
	DNSAddr  string // loopback DNS listener, 127.0.0.1:port
	UILocal  string // optional loopback UI listener
}

func FreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	p := ln.Addr().(*net.TCPAddr).Port
	pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", p))
	if err != nil {
		return FreePort(t)
	}
	pc.Close()
	return p
}

func docker(args ...string) (string, error) {
	out, err := exec.Command("docker", args...).CombinedOutput()
	return string(out), err
}

// RunContainer starts image with args and env. mounts maps host path to
// container path (read-only).
func RunContainer(t *testing.T, name, image string, args []string, env map[string]string, mounts map[string]string) {
	t.Helper()
	_, _ = docker("rm", "-f", name)
	run := []string{"run", "-d", "--name", name, "--network", "host", "-e", "TS_NO_LOGS_NO_SUPPORT=true"}
	for k, v := range env {
		run = append(run, "-e", k+"="+v)
	}
	for h, c := range mounts {
		run = append(run, "-v", h+":"+c)
	}
	run = append(run, image)
	run = append(run, args...)
	if out, err := docker(run...); err != nil {
		t.Fatalf("docker run %s: %v\n%s", name, err, out)
	}
}

func Logs(name string) string {
	out, _ := docker("logs", name)
	return out
}

func Running(name string) (bool, int) {
	out, err := docker("inspect", "-f", "{{.State.Running}} {{.State.ExitCode}}", name)
	if err != nil {
		return false, -1
	}
	var running bool
	var code int
	fmt.Sscanf(strings.TrimSpace(out), "%t %d", &running, &code)
	return running, code
}

func Remove(name string) { _, _ = docker("rm", "-f", name) }

func Signal(name, sig string) { _, _ = docker("kill", "-s", sig, name) }

// Outcome is how a started container ended up.
type Outcome struct {
	Ready    bool
	Exited   bool
	ExitCode int
	Waited   time.Duration
	Logs     string
}

// WaitOutcome polls until /ready is 200, the container exits, or timeout.
func WaitOutcome(name, httpAddr string, timeout time.Duration) Outcome {
	start := time.Now()
	c := &http.Client{Timeout: 2 * time.Second}
	for time.Since(start) < timeout {
		if running, code := Running(name); !running {
			return Outcome{Exited: true, ExitCode: code, Waited: time.Since(start), Logs: Logs(name)}
		}
		if httpAddr != "" {
			if resp, err := c.Get("http://" + httpAddr + "/ready"); err == nil {
				resp.Body.Close()
				if resp.StatusCode == 200 {
					return Outcome{Ready: true, Waited: time.Since(start), Logs: Logs(name)}
				}
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	return Outcome{Waited: time.Since(start), Logs: Logs(name)}
}

// RunOnce runs image to completion (or timeout) and returns exit code and
// output. A container still running at timeout is removed and reported as
// running (-1).
func RunOnce(image string, args []string, env map[string]string, timeout time.Duration) (int, string) {
	name := fmt.Sprintf("e2e-once-%d", time.Now().UnixNano())
	run := []string{"run", "-d", "--name", name, "--network", "none", "-e", "TS_NO_LOGS_NO_SUPPORT=true"}
	for k, v := range env {
		run = append(run, "-e", k+"="+v)
	}
	run = append(run, image)
	run = append(run, args...)
	if out, err := docker(run...); err != nil {
		return -2, out
	}
	defer Remove(name)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", "wait", name).CombinedOutput()
	if err != nil {
		return -1, Logs(name)
	}
	var code int
	fmt.Sscanf(strings.TrimSpace(string(out)), "%d", &code)
	return code, Logs(name)
}
