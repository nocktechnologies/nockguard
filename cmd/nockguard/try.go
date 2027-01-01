package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/nocktechnologies/nockguard/internal/policy"
)

const tryTimeout = 15 * time.Second

type tryReply struct {
	ID     json.RawMessage `json:"id"`
	Result struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	} `json:"result"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

func runTry() int {
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Try failed: %v\n", err)
		return 1
	}
	return runTryWith(exe, tryTimeout)
}

func runTryWith(exe string, timeout time.Duration) int {
	read, denied, proof, err := tryDemo(exe, timeout)
	if err == nil {
		fmt.Printf("read_file: allowed — %s\n", read)
		fmt.Printf("write_file: denied — %s\n", denied)
		fmt.Println(proof)
		fmt.Println("Next: Set up your MCP client using the README's Connect your MCP client section.")
		return 0
	}
	var cleanup *tryCleanupError
	if errors.As(err, &cleanup) {
		err = cleanup.cause
	}
	switch {
	case errors.Is(err, context.Canceled):
		fmt.Fprintln(os.Stderr, "Stopped.")
	case errors.Is(err, context.DeadlineExceeded):
		fmt.Fprintf(os.Stderr, "Stopped: the sample did not finish within %g seconds.\n", timeout.Seconds())
	case err != nil:
		fmt.Fprintf(os.Stderr, "Try failed: %v\n", err)
	default:
		fmt.Fprintln(os.Stderr, "Try failed: the sample folder could not be removed.")
	}
	if cleanup != nil {
		fmt.Fprintln(os.Stderr, cleanup)
	}
	return 1
}

type tryCleanupError struct {
	path    string
	cause   error
	cleanup error
}

func (e *tryCleanupError) Error() string {
	return fmt.Sprintf("The sample folder %s could not be removed: %v. It holds a throwaway signing key, delete it by hand.", e.path, e.cleanup)
}

func (e *tryCleanupError) Unwrap() error { return e.cause }

// tryDemo keeps all paths inside a private, throwaway home. Child processes get
// an explicit environment so a user's Guard or NockCC configuration cannot
// choose an approver, key, policy, forwarding endpoint, or audit location.
func tryDemo(exe string, timeout time.Duration) (read, denied, proof string, err error) {
	signalCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(signalCtx, timeout)
	defer cancel()
	home, err := os.MkdirTemp("", "nockguard-try-")
	if err != nil {
		return "", "", "", fmt.Errorf("creating the temporary folder: %w", err)
	}
	absoluteHome, absErr := filepath.Abs(home)
	if absErr != nil {
		cause := fmt.Errorf("resolving the temporary folder: %w", absErr)
		if cleanErr := os.RemoveAll(home); cleanErr != nil {
			return "", "", "", &tryCleanupError{home, cause, cleanErr}
		}
		return "", "", "", cause
	}
	home = absoluteHome
	defer func() {
		if cleanErr := os.RemoveAll(home); cleanErr != nil {
			err = &tryCleanupError{home, err, cleanErr}
		}
	}()
	policyPath := filepath.Join(home, ".nockguard", "policy.yaml")
	if _, err := policy.WriteStarter(policyPath, false); err != nil {
		return "", "", "", fmt.Errorf("creating the starter policy: %w", err)
	}
	readPath := filepath.Join(home, "hello.txt")
	writePath := filepath.Join(home, "denied.txt")
	if err := os.WriteFile(readPath, []byte("NockGuard read succeeded\n"), 0o600); err != nil {
		return "", "", "", fmt.Errorf("creating the sample file: %w", err)
	}
	env := tryEnvironment(home)
	keygen := tryCommand(ctx, exe, "keygen", "--agent", "coder")
	keygen.Env = env
	if output, keyErr := keygen.CombinedOutput(); keyErr != nil {
		if ctx.Err() != nil {
			return "", "", "", ctx.Err()
		}
		return "", "", "", fmt.Errorf("creating the throwaway signing key: %v (%s)", keyErr, strings.TrimSpace(string(output)))
	}
	if ctx.Err() != nil {
		return "", "", "", ctx.Err()
	}

	if err := os.Symlink(exe, filepath.Join(home, "nockguard")); err != nil {
		return "", "", "", fmt.Errorf("linking the sample server: %w", err)
	}
	readCall, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "read_file", "arguments": map[string]string{"path": "hello.txt"}}})
	if err != nil {
		return "", "", "", err
	}
	writeCall, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{"name": "write_file", "arguments": map[string]string{"path": "denied.txt", "content": "should not appear"}}})
	if err != nil {
		return "", "", "", err
	}
	cmd := tryCommand(ctx, exe, "proxy", "--upstream", "./nockguard try-stub", "--agent", "coder", "--policy", policyPath)
	cmd.Dir = home
	cmd.Env = env
	var proxyErrors bytes.Buffer
	cmd.Stderr = &proxyErrors
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return "", "", "", fmt.Errorf("connecting to the proxy: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", "", "", fmt.Errorf("reading the proxy: %w", err)
	}
	if err := cmd.Start(); err != nil {
		if ctx.Err() != nil {
			return "", "", "", ctx.Err()
		}
		return "", "", "", fmt.Errorf("starting the proxy: %w", err)
	}
	replies := bufio.NewReader(stdout)
	readReply, readErr := callTryProxy(stdin, replies, string(readCall)+"\n", "1")
	var writeReply tryReply
	var writeErr error
	if readErr == nil {
		writeReply, writeErr = callTryProxy(stdin, replies, string(writeCall)+"\n", "2")
	}
	_ = stdin.Close()
	waitErr := cmd.Wait()
	if ctx.Err() != nil {
		return "", "", "", ctx.Err()
	}
	if readErr != nil || writeErr != nil || waitErr != nil {
		return "", "", "", fmt.Errorf("proxy exchange failed: read=%v write=%v exit=%v; %s", readErr, writeErr, waitErr, strings.TrimSpace(proxyErrors.String()))
	}
	if readReply.Error != nil || len(readReply.Result.Content) != 1 || readReply.Result.Content[0].Text != "NockGuard read succeeded\n" {
		return "", "", "", fmt.Errorf("read_file did not return the sample text")
	}
	if writeReply.Error == nil || !strings.Contains(writeReply.Error.Message, `tool "write_file" denied by policy`) {
		return "", "", "", fmt.Errorf("write_file was not denied by the policy")
	}
	if _, statErr := os.Stat(writePath); !errors.Is(statErr, os.ErrNotExist) {
		return "", "", "", fmt.Errorf("the denied file was written or could not be checked: %v", statErr)
	}
	verify := tryCommand(ctx, exe, "verify", "--agent", "coder")
	verify.Env = env
	output, verifyErr := verify.CombinedOutput()
	if verifyErr != nil {
		if ctx.Err() != nil {
			return "", "", "", ctx.Err()
		}
		return "", "", "", fmt.Errorf("the signed trail did not verify: %v (%s)", verifyErr, strings.TrimSpace(string(output)))
	}
	for _, line := range strings.Split(string(output), "\n") {
		if line == "VERDICT: PROTECTED" {
			if ctx.Err() != nil {
				return "", "", "", ctx.Err()
			}
			return strings.TrimSpace(readReply.Result.Content[0].Text), writeReply.Error.Message, line, nil
		}
	}
	return "", "", "", fmt.Errorf("the signed trail did not report PROTECTED: %s", strings.TrimSpace(string(output)))
}

func tryCommand(ctx context.Context, exe string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, exe, args...)
	// The proxy's stopOnSignal also kills its upstream process group.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 3 * time.Second
	return cmd
}

func tryEnvironment(home string) []string {
	env := make([]string, 0, len(os.Environ())+1)
	for _, item := range os.Environ() {
		name, _, _ := strings.Cut(item, "=")
		if name == "HOME" || strings.HasPrefix(name, "NOCKGUARD_") || strings.HasPrefix(name, "NOCKCC_") {
			continue
		}
		env = append(env, item)
	}
	return append(env, "HOME="+home)
}

func callTryProxy(stdin io.Writer, stdout *bufio.Reader, request, id string) (tryReply, error) {
	if _, err := io.WriteString(stdin, request); err != nil {
		return tryReply{}, err
	}
	line, err := stdout.ReadBytes('\n')
	if err != nil {
		return tryReply{}, err
	}
	var reply tryReply
	if err := json.Unmarshal(line, &reply); err != nil {
		return tryReply{}, err
	}
	if string(reply.ID) != id {
		return tryReply{}, fmt.Errorf("unexpected reply id %s, wanted %s", reply.ID, id)
	}
	return reply, nil
}

func runTryStub(args []string) int {
	if len(args) != 0 {
		fmt.Fprintln(os.Stderr, "usage: nockguard try-stub")
		return 1
	}
	root, err := os.OpenRoot(".")
	if err != nil {
		fmt.Fprintf(os.Stderr, "try-stub failed: %v\n", err)
		return 1
	}
	defer root.Close()
	if err := serveTryStub(root, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "try-stub failed: %v\n", err)
		return 1
	}
	return 0
}

func serveTryStub(root *os.Root, input io.Reader, output io.Writer) error {
	scanner := bufio.NewScanner(input)
	for scanner.Scan() {
		var request struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name      string `json:"name"`
				Arguments struct {
					Path    string `json:"path"`
					Content string `json:"content"`
				} `json:"arguments"`
			} `json:"params"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &request); err != nil {
			return err
		}
		if request.Method != "tools/call" || len(request.ID) == 0 {
			return fmt.Errorf("expected a tools/call request")
		}
		path := request.Params.Arguments.Path
		var answer string
		switch request.Params.Name {
		case "read_file":
			data, err := root.ReadFile(path)
			if err != nil {
				return err
			}
			answer = string(data)
		case "write_file":
			if err := root.WriteFile(path, []byte(request.Params.Arguments.Content), 0o600); err != nil {
				return err
			}
			answer = "file written"
		default:
			return fmt.Errorf("unknown sample tool %q", request.Params.Name)
		}
		response, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": request.ID, "result": map[string]any{"content": []map[string]string{{"type": "text", "text": answer}}}})
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintln(output, string(response)); err != nil {
			return err
		}
	}
	return scanner.Err()
}
