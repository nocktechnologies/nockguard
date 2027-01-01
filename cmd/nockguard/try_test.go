package main

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nocktechnologies/nockguard/internal/approval"
)

func TestTryCommandIsolatedAndCleansUp(t *testing.T) {
	binDir := filepath.Join(t.TempDir(), "binary with space")
	if err := os.Mkdir(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(binDir, "nockguard")
	build := exec.Command("go", "build", "-o", bin, ".")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, output)
	}
	for _, existing := range []bool{false, true} {
		name := "empty home"
		if existing {
			name = "existing home"
		}
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			tempParent := filepath.Join(t.TempDir(), "temp with space")
			if err := os.Mkdir(tempParent, 0o700); err != nil {
				t.Fatal(err)
			}
			files := map[string]string{}
			if existing {
				files["policy.yaml"] = "existing policy\n"
				files["keys/coder.ed25519"] = "existing private key\n"
				files["keys/coder.pub"] = "existing public key\n"
				files["logs/coder.audit.jsonl"] = "existing trail\n"
				for name, value := range files {
					path := filepath.Join(home, ".nockguard", name)
					if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			cmd := exec.Command(bin, "try")
			cmd.Env = append(tryEnvironment(home), "TMPDIR="+tempParent,
				"NOCKGUARD_AGENT_CODER_ED25519_KEY=bad-key",
				"NOCKGUARD_APPROVAL_TEST=approve",
				"NOCKCC_BASE_URL=http://127.0.0.1:1")
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("try: %v\n%s", err, output)
			}
			for _, want := range []string{"read_file: allowed — NockGuard read succeeded", "write_file: denied — nockguard: tool \"write_file\" denied by policy", "VERDICT: PROTECTED", "Next: Set up your MCP client"} {
				if !strings.Contains(string(output), want) {
					t.Fatalf("output missing %q:\n%s", want, output)
				}
			}
			entries, err := os.ReadDir(tempParent)
			if err != nil || len(entries) != 0 {
				t.Fatalf("temporary folder remains: %v, %v", entries, err)
			}
			if existing {
				for name, want := range files {
					got, err := os.ReadFile(filepath.Join(home, ".nockguard", name))
					if err != nil || string(got) != want {
						t.Fatalf("existing %s changed: %q, %v", name, got, err)
					}
				}
			} else if _, err := os.Stat(filepath.Join(home, ".nockguard")); !os.IsNotExist(err) {
				t.Fatalf("empty home changed: %v", err)
			}
		})
	}
}

func TestTryStubCanWriteWithoutProxy(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	request := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"direct.txt","content":"direct write"}}}` + "\n"
	var output bytes.Buffer
	if err := serveTryStub(root, strings.NewReader(request), &output); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "direct.txt")); err != nil || string(got) != "direct write" {
		t.Fatalf("stub did not write directly: %q, %v", got, err)
	}
	if !strings.Contains(output.String(), "file written") {
		t.Fatalf("missing direct write answer: %s", output.String())
	}
}

func TestTryRelativeTMPDIR(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "nockguard")
	build := exec.Command("go", "build", "-o", bin, ".")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, output)
	}
	workDir := t.TempDir()
	tempParent := filepath.Join(workDir, "temp with space")
	if err := os.Mkdir(tempParent, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "try")
	cmd.Dir = workDir
	cmd.Env = append(tryEnvironment(t.TempDir()), "TMPDIR=./temp with space")
	output, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(output), "VERDICT: PROTECTED") {
		t.Fatalf("try with relative TMPDIR: %v\n%s", err, output)
	}
	entries, err := os.ReadDir(tempParent)
	if err != nil || len(entries) != 0 {
		t.Fatalf("sample folder remains: %v, %v", entries, err)
	}
}

func TestTryCleanupErrorMessage(t *testing.T) {
	err := &tryCleanupError{"/tmp/sample folder", context.Canceled, errors.New("permission denied")}
	want := "The sample folder /tmp/sample folder could not be removed: permission denied. It holds a throwaway signing key, delete it by hand."
	if got := err.Error(); got != want {
		t.Fatalf("cleanup message = %q, want %q", got, want)
	}
}

func TestTryStubRefusesLinkOutsideFolder(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("unchanged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "escape.txt")); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for _, name := range []string{"read_file", "write_file"} {
		request := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"` + name + `","arguments":{"path":"escape.txt","content":"changed"}}}` + "\n"
		if err := serveTryStub(root, strings.NewReader(request), &bytes.Buffer{}); err == nil {
			t.Fatalf("%s followed link outside sample folder", name)
		}
	}
	if got, err := os.ReadFile(outside); err != nil || string(got) != "unchanged" {
		t.Fatalf("outside file changed: %q, %v", got, err)
	}
}

func TestTryFailureCleansUp(t *testing.T) {
	parent := t.TempDir()
	t.Setenv("TMPDIR", parent)
	_, _, _, err := tryDemo(filepath.Join(parent, "missing-binary"), tryTimeout)
	if err == nil || !strings.Contains(err.Error(), "creating the throwaway signing key") {
		t.Fatalf("expected a post-creation failure, got %v", err)
	}
	entries, err := os.ReadDir(parent)
	if err != nil || len(entries) != 0 {
		t.Fatalf("failed try left temporary folder: %v, %v", entries, err)
	}
}

func TestTryStopsAndCleansUp(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "nockguard")
	build := exec.Command("go", "build", "-o", bin, ".")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, output)
	}
	wrapper := filepath.Join(t.TempDir(), "slow-stub")
	if err := os.WriteFile(wrapper, []byte("#!/bin/sh\nif [ \"$1\" = try-stub ]; then printf '%s\\n' \"$$\" > \"$TRY_STUB_PID_FILE.tmp\"; mv \"$TRY_STUB_PID_FILE.tmp\" \"$TRY_STUB_PID_FILE\"; exec sleep 60; fi\nexec \"$TRY_REAL_BIN\" \"$@\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		signal os.Signal
	}{
		{"interrupt", os.Interrupt},
		{"sigterm", syscall.SIGTERM},
		{"deadline", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			pidFile := filepath.Join(t.TempDir(), "slow-stub.pid")
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTryProcessHelper$")
			cmd.WaitDelay = 2 * time.Second
			cmd.Env = append(os.Environ(), "NOCKGUARD_HELP_TEST_ARGS=1", "TRY_TEST_HELPER=1", "TRY_TEST_EXEC="+wrapper, "TRY_REAL_BIN="+bin, "TRY_TEST_TIMEOUT=3s", "TRY_STUB_PID_FILE="+pidFile, "TMPDIR="+parent)
			var output bytes.Buffer
			cmd.Stderr = &output
			started := time.Now()
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			var upstreamPID int
			for time.Since(started) < 8*time.Second {
				data, err := os.ReadFile(pidFile)
				if err == nil {
					upstreamPID, err = strconv.Atoi(strings.TrimSpace(string(data)))
					if err != nil {
						t.Fatal(err)
					}
					break
				}
				if !os.IsNotExist(err) {
					t.Fatal(err)
				}
				time.Sleep(10 * time.Millisecond)
			}
			if upstreamPID == 0 {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				t.Fatal("slow upstream did not start before stop")
			}
			if tc.signal != nil {
				if err := cmd.Process.Signal(tc.signal); err != nil {
					t.Fatal(err)
				}
			}
			if err := cmd.Wait(); err == nil {
				t.Fatal("stopped try exited successfully")
			}
			if time.Since(started) >= 10*time.Second {
				t.Fatal("stopped try took 10 seconds or more")
			}
			wantStop := "Stopped."
			if tc.signal == nil {
				wantStop = "Stopped: the sample did not finish within 3 seconds."
			}
			if !strings.Contains(output.String(), wantStop) {
				t.Fatalf("missing stop message %q: %s", wantStop, output.String())
			}
			goneDeadline := time.Now().Add(2 * time.Second)
			for {
				err := syscall.Kill(upstreamPID, 0)
				if err == syscall.ESRCH {
					break
				}
				if err != nil || time.Now().After(goneDeadline) {
					t.Fatalf("slow upstream %d remains after stop: %v", upstreamPID, err)
				}
				time.Sleep(10 * time.Millisecond)
			}
			entries, err := os.ReadDir(parent)
			if err != nil || len(entries) != 0 {
				t.Fatalf("stopped try left temporary folder: %v, %v", entries, err)
			}
		})
	}
}

func TestTryProcessHelper(t *testing.T) {
	if os.Getenv("TRY_TEST_HELPER") != "1" {
		return
	}
	timeout, err := time.ParseDuration(os.Getenv("TRY_TEST_TIMEOUT"))
	if err != nil {
		t.Fatal(err)
	}
	os.Exit(runTryWith(os.Getenv("TRY_TEST_EXEC"), timeout))
}

func TestTryEnvironmentDropsGuardAndNockCCVariables(t *testing.T) {
	t.Setenv("NOCKGUARD_APPROVER", "local")
	t.Setenv("NOCKCC_API_KEY", "sentinel")
	env := tryEnvironment("/private-home")
	for _, item := range env {
		if strings.HasPrefix(item, "NOCKGUARD_") || strings.HasPrefix(item, "NOCKCC_") {
			t.Fatalf("sensitive configuration reached demo child: %s", strings.SplitN(item, "=", 2)[0])
		}
	}
	if env[len(env)-1] != "HOME=/private-home" {
		t.Fatalf("wrong demo home: %q", env[len(env)-1])
	}
}

func TestParseCommandPreservesBackslash(t *testing.T) {
	got := parseCommand(`server --pattern \d+`)
	if strings.Join(got, "|") != `server|--pattern|\d+` {
		t.Fatalf("parse = %q", got)
	}
}

func TestNoApproverStartMessage(t *testing.T) {
	t.Setenv(approval.EnvTestSeam, "")
	t.Setenv(approval.EnvApprover, "")
	t.Setenv(approval.EnvBotToken, "")
	t.Setenv(approval.EnvChatID, "")
	var output bytes.Buffer
	if got := buildApprover(log.New(&output, "", 0)); got != nil {
		t.Fatalf("unexpected approver: %T", got)
	}
	message := output.String()
	if strings.Count(message, "Calls that need approval are refused") != 1 || !strings.Contains(message, "NOCKGUARD_APPROVER=local") || !strings.Contains(message, "README") || strings.Contains(message, "Phase 5") {
		t.Fatalf("unclear start message: %s", message)
	}
}
