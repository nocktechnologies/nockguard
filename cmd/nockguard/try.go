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
	"path/filepath"
	"strings"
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
	if err == nil {
		var read, denied, proof string
		read, denied, proof, err = tryDemo(exe)
		if err == nil {
			fmt.Printf("read_file: allowed — %s\n", read)
			fmt.Printf("write_file: denied — %s\n", denied)
			fmt.Println(proof)
			fmt.Println("Next: Set up your MCP client using the README's Connect your MCP client section.")
			return 0
		}
	}
	fmt.Fprintf(os.Stderr, "Try failed: %v\n", err)
	return 1
}

// tryDemo keeps all paths inside a private, throwaway home. Child processes get
// an explicit environment so a user's Guard or NockCC configuration cannot
// choose an approver, key, policy, forwarding endpoint, or audit location.
func tryDemo(exe string) (read, denied, proof string, err error) {
	home, err := os.MkdirTemp("", "nockguard-try-")
	if err != nil {
		return "", "", "", fmt.Errorf("creating the temporary folder: %w", err)
	}
	defer func() {
		if cleanErr := os.RemoveAll(home); cleanErr != nil {
			err = errors.Join(err, fmt.Errorf("removing the temporary folder: %w", cleanErr))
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
	ctx, cancel := context.WithTimeout(context.Background(), tryTimeout)
	defer cancel()
	keygen := exec.CommandContext(ctx, exe, "keygen", "--agent", "coder")
	keygen.Env = env
	if output, keyErr := keygen.CombinedOutput(); keyErr != nil {
		return "", "", "", fmt.Errorf("creating the throwaway signing key: %v (%s)", keyErr, strings.TrimSpace(string(output)))
	}

	// --upstream is one command-line string. Quoting each path lets the same
	// parser used by ordinary proxy calls preserve spaces in both paths.
	upstream := quoteTryArg(exe) + " try-stub --root " + quoteTryArg(home)
	cmd := exec.CommandContext(ctx, exe, "proxy", "--upstream", upstream, "--agent", "coder", "--policy", policyPath)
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
		return "", "", "", fmt.Errorf("starting the proxy: %w", err)
	}
	replies := bufio.NewReader(stdout)
	readCall := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":%q}}}`+"\n", readPath)
	writeCall := fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"write_file","arguments":{"path":%q,"content":"should not appear"}}}`+"\n", writePath)
	readReply, readErr := callTryProxy(stdin, replies, readCall, "1")
	var writeReply tryReply
	var writeErr error
	if readErr == nil {
		writeReply, writeErr = callTryProxy(stdin, replies, writeCall, "2")
	}
	_ = stdin.Close()
	waitErr := cmd.Wait()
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
	verify := exec.CommandContext(ctx, exe, "verify", "--agent", "coder")
	verify.Env = env
	output, verifyErr := verify.CombinedOutput()
	if verifyErr != nil {
		return "", "", "", fmt.Errorf("the signed trail did not verify: %v (%s)", verifyErr, strings.TrimSpace(string(output)))
	}
	for _, line := range strings.Split(string(output), "\n") {
		if line == "VERDICT: PROTECTED" {
			return strings.TrimSpace(readReply.Result.Content[0].Text), writeReply.Error.Message, line, nil
		}
	}
	return "", "", "", fmt.Errorf("the signed trail did not report PROTECTED: %s", strings.TrimSpace(string(output)))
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

func quoteTryArg(value string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value) + `"`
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
	if len(args) != 2 || args[0] != "--root" {
		fmt.Fprintln(os.Stderr, "usage: nockguard try-stub --root <folder>")
		return 1
	}
	if err := serveTryStub(args[1], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "try-stub failed: %v\n", err)
		return 1
	}
	return 0
}

func serveTryStub(root string, input io.Reader, output io.Writer) error {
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
		rel, err := filepath.Rel(root, path)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("file is outside the sample folder")
		}
		var answer string
		switch request.Params.Name {
		case "read_file":
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			answer = string(data)
		case "write_file":
			if err := os.WriteFile(path, []byte(request.Params.Arguments.Content), 0o600); err != nil {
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
