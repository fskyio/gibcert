// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 FSKY <development@fsky.io>
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package challenge

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os/exec"
	"sync"
	"time"

	"gitfield.org/fsky/gibcert/internal/subenv"
)

// HTTP01Responder serves ACME http-01 challenges on a standalone listener.
type HTTP01Responder interface {
	Present(token, keyAuth string) (cleanup func(), err error)
	Shutdown(ctx context.Context) error
}

// TLSALPN01Responder serves ACME tls-alpn-01 challenges on a standalone listener.
type TLSALPN01Responder interface {
	Present(domain string, cert tls.Certificate) (cleanup func(), err error)
	Shutdown() error
}

var (
	standaloneHelperMu   sync.RWMutex
	standaloneHelperProg string
	standaloneHelperArgs []string
)

// SetStandaloneHelper configures standalone HTTP-01 and TLS-ALPN-01 listeners
// to run in an isolated child process invoked as "<program> <prefixArgs...>
// --mode ... --listen ..." with a minimal scrubbed environment. Pass an empty
// program to clear the helper configuration.
func SetStandaloneHelper(program string, prefixArgs ...string) {
	standaloneHelperMu.Lock()
	defer standaloneHelperMu.Unlock()
	standaloneHelperProg = program
	if program == "" {
		standaloneHelperArgs = nil
	} else {
		standaloneHelperArgs = append([]string(nil), prefixArgs...)
	}
}

func standaloneHelperConfig() (string, []string) {
	standaloneHelperMu.RLock()
	defer standaloneHelperMu.RUnlock()
	if standaloneHelperProg == "" {
		return "", nil
	}
	return standaloneHelperProg, append([]string(nil), standaloneHelperArgs...)
}

// StartHTTP01Standalone starts an HTTP-01 standalone listener. When a helper
// subprocess is configured via SetStandaloneHelper, the listener runs in that
// isolated subprocess with no access to gibcert state, config, or secrets.
func StartHTTP01Standalone(listen string) (HTTP01Responder, error) {
	if prog, prefix := standaloneHelperConfig(); prog != "" {
		return startIsolatedHTTP01(prog, prefix, listen)
	}
	h := &HTTP01Standalone{Listen: listen}
	if err := h.Start(); err != nil {
		return nil, err
	}
	return h, nil
}

// StartTLSALPN01Standalone starts a TLS-ALPN-01 standalone listener. When a
// helper subprocess is configured via SetStandaloneHelper, the listener runs
// in that isolated subprocess with no access to gibcert state, config, or
// secrets.
func StartTLSALPN01Standalone(listen string) (TLSALPN01Responder, error) {
	if prog, prefix := standaloneHelperConfig(); prog != "" {
		return startIsolatedTLSALPN01(prog, prefix, listen)
	}
	s := &TLSALPN01Standalone{Listen: listen}
	if err := s.Start(); err != nil {
		return nil, err
	}
	return s, nil
}

const maxStandaloneMessageBytes = 1 << 20

type standaloneCommand struct {
	Op      string `json:"op"`
	Token   string `json:"token,omitempty"`
	KeyAuth string `json:"key_auth,omitempty"`
	Domain  string `json:"domain,omitempty"`
	CertPEM string `json:"cert_pem,omitempty"`
	KeyPEM  string `json:"key_pem,omitempty"`
}

type standaloneReply struct {
	OK    bool   `json:"ok"`
	Addr  string `json:"addr,omitempty"`
	Error string `json:"error,omitempty"`
}

// RunStandaloneHelper implements the isolated standalone listener subprocess.
// It binds the requested HTTP-01 or TLS-ALPN-01 TCP socket, emits one startup
// JSON line on stdout, and processes newline-delimited JSON commands from
// stdin until receiving "shutdown" or EOF (which also cleanly shuts down the
// listener if the parent exits unexpectedly).
func RunStandaloneHelper(args []string, in io.Reader, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("__standalone", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var mode, listen string
	fs.StringVar(&mode, "mode", "", "challenge mode: http-01 or tls-alpn-01")
	fs.StringVar(&listen, "listen", "", "address to listen on")
	if err := fs.Parse(args); err != nil {
		writeStandaloneReply(out, standaloneReply{Error: err.Error()})
		return 2
	}
	if fs.NArg() != 0 {
		writeStandaloneReply(out, standaloneReply{Error: "unexpected positional arguments"})
		return 2
	}

	switch mode {
	case "http-01":
		return runHTTP01Helper(listen, in, out)
	case "tls-alpn-01":
		return runTLSALPN01Helper(listen, in, out)
	default:
		writeStandaloneReply(out, standaloneReply{Error: fmt.Sprintf("unsupported standalone mode %q", mode)})
		return 2
	}
}

func runHTTP01Helper(listen string, in io.Reader, out io.Writer) int {
	srv := &HTTP01Standalone{Listen: listen}
	if err := srv.Start(); err != nil {
		writeStandaloneReply(out, standaloneReply{Error: err.Error()})
		return 1
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()
	writeStandaloneReply(out, standaloneReply{OK: true, Addr: srv.Addr()})

	cleanups := map[string]func(){}
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 4096), maxStandaloneMessageBytes)
	for scanner.Scan() {
		var cmd standaloneCommand
		if err := json.Unmarshal(scanner.Bytes(), &cmd); err != nil {
			writeStandaloneReply(out, standaloneReply{Error: "decode command: " + err.Error()})
			continue
		}
		switch cmd.Op {
		case "present":
			if cmd.Token == "" || cmd.KeyAuth == "" {
				writeStandaloneReply(out, standaloneReply{Error: "present requires token and key_auth"})
				continue
			}
			cleanup, err := srv.Present(cmd.Token, cmd.KeyAuth)
			if err != nil {
				writeStandaloneReply(out, standaloneReply{Error: err.Error()})
				continue
			}
			cleanups[cmd.Token] = cleanup
			writeStandaloneReply(out, standaloneReply{OK: true})
		case "revoke":
			if fn, ok := cleanups[cmd.Token]; ok {
				fn()
				delete(cleanups, cmd.Token)
			}
			writeStandaloneReply(out, standaloneReply{OK: true})
		case "shutdown":
			writeStandaloneReply(out, standaloneReply{OK: true})
			return 0
		default:
			writeStandaloneReply(out, standaloneReply{Error: fmt.Sprintf("unknown op %q", cmd.Op)})
		}
	}
	return 0
}

func runTLSALPN01Helper(listen string, in io.Reader, out io.Writer) int {
	srv := &TLSALPN01Standalone{Listen: listen}
	if err := srv.Start(); err != nil {
		writeStandaloneReply(out, standaloneReply{Error: err.Error()})
		return 1
	}
	defer func() { _ = srv.Shutdown() }()
	writeStandaloneReply(out, standaloneReply{OK: true, Addr: srv.Addr()})

	cleanups := map[string]func(){}
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 4096), maxStandaloneMessageBytes)
	for scanner.Scan() {
		var cmd standaloneCommand
		if err := json.Unmarshal(scanner.Bytes(), &cmd); err != nil {
			writeStandaloneReply(out, standaloneReply{Error: "decode command: " + err.Error()})
			continue
		}
		switch cmd.Op {
		case "present":
			if cmd.Domain == "" || cmd.CertPEM == "" || cmd.KeyPEM == "" {
				writeStandaloneReply(out, standaloneReply{Error: "present requires domain, cert_pem, and key_pem"})
				continue
			}
			cert, err := tls.X509KeyPair([]byte(cmd.CertPEM), []byte(cmd.KeyPEM))
			if err != nil {
				writeStandaloneReply(out, standaloneReply{Error: "parse challenge certificate: " + err.Error()})
				continue
			}
			cleanup, err := srv.Present(cmd.Domain, cert)
			if err != nil {
				writeStandaloneReply(out, standaloneReply{Error: err.Error()})
				continue
			}
			cleanups[challengeKey(cmd.Domain)] = cleanup
			writeStandaloneReply(out, standaloneReply{OK: true})
		case "revoke":
			k := challengeKey(cmd.Domain)
			if fn, ok := cleanups[k]; ok {
				fn()
				delete(cleanups, k)
			}
			writeStandaloneReply(out, standaloneReply{OK: true})
		case "shutdown":
			writeStandaloneReply(out, standaloneReply{OK: true})
			return 0
		default:
			writeStandaloneReply(out, standaloneReply{Error: fmt.Sprintf("unknown op %q", cmd.Op)})
		}
	}
	return 0
}

func writeStandaloneReply(out io.Writer, reply standaloneReply) {
	b, err := json.Marshal(reply)
	if err != nil {
		return
	}
	_, _ = out.Write(append(b, '\n'))
}

type standaloneProcess struct {
	mu     sync.Mutex
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Scanner
	stderr *limitedOutput
	addr   string
	closed bool
	waitCh chan error
}

func startStandaloneProcess(program string, prefixArgs []string, mode, listen string) (*standaloneProcess, error) {
	args := make([]string, 0, len(prefixArgs)+4)
	args = append(args, prefixArgs...)
	args = append(args, "--mode", mode, "--listen", listen)

	cmd := exec.Command(program, args...)
	cmd.Env = subenv.Minimal()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("standalone helper stdin: %w", err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("standalone helper stdout: %w", err)
	}
	stderrBuf := &limitedOutput{Limit: 16 * 1024}
	cmd.Stderr = stderrBuf

	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("start standalone helper: %w", err)
	}

	p := &standaloneProcess{
		cmd:    cmd,
		stdin:  stdin,
		stdout: bufio.NewScanner(stdoutPipe),
		stderr: stderrBuf,
		waitCh: make(chan error, 1),
	}
	p.stdout.Buffer(make([]byte, 4096), maxStandaloneMessageBytes)
	go func() {
		p.waitCh <- cmd.Wait()
	}()

	reply, err := p.readReply()
	if err != nil {
		_ = p.shutdown(5 * time.Second)
		if diag := stderrBuf.String(); diag != "" {
			return nil, fmt.Errorf("standalone helper startup: %w (%s)", err, diag)
		}
		return nil, fmt.Errorf("standalone helper startup: %w", err)
	}
	if !reply.OK {
		_ = p.shutdown(5 * time.Second)
		return nil, errors.New(reply.Error)
	}
	p.addr = reply.Addr
	return p, nil
}

func (p *standaloneProcess) Addr() string {
	return p.addr
}

func (p *standaloneProcess) call(cmd standaloneCommand) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return errors.New("standalone helper is shut down")
	}
	b, err := json.Marshal(cmd)
	if err != nil {
		return err
	}
	if _, err := p.stdin.Write(append(b, '\n')); err != nil {
		return fmt.Errorf("write standalone helper: %w", err)
	}
	reply, err := p.readReply()
	if err != nil {
		return err
	}
	if !reply.OK {
		return errors.New(reply.Error)
	}
	return nil
}

func (p *standaloneProcess) readReply() (standaloneReply, error) {
	if !p.stdout.Scan() {
		if err := p.stdout.Err(); err != nil {
			return standaloneReply{}, err
		}
		return standaloneReply{}, io.EOF
	}
	var reply standaloneReply
	if err := json.Unmarshal(p.stdout.Bytes(), &reply); err != nil {
		return standaloneReply{}, fmt.Errorf("decode helper reply: %w", err)
	}
	return reply, nil
}

func (p *standaloneProcess) shutdown(timeout time.Duration) error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	if b, err := json.Marshal(standaloneCommand{Op: "shutdown"}); err == nil {
		_, _ = p.stdin.Write(append(b, '\n'))
		_, _ = p.readReply()
	}
	_ = p.stdin.Close()
	p.mu.Unlock()

	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-p.waitCh:
		return err
	case <-timer.C:
		if p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
		}
		return <-p.waitCh
	}
}

type isolatedHTTP01 struct {
	proc *standaloneProcess
}

func startIsolatedHTTP01(program string, prefixArgs []string, listen string) (*isolatedHTTP01, error) {
	proc, err := startStandaloneProcess(program, prefixArgs, "http-01", listen)
	if err != nil {
		return nil, err
	}
	return &isolatedHTTP01{proc: proc}, nil
}

func (h *isolatedHTTP01) Addr() string { return h.proc.Addr() }

func (h *isolatedHTTP01) Present(token, keyAuth string) (func(), error) {
	if err := h.proc.call(standaloneCommand{Op: "present", Token: token, KeyAuth: keyAuth}); err != nil {
		return nil, err
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = h.proc.call(standaloneCommand{Op: "revoke", Token: token})
		})
	}, nil
}

func (h *isolatedHTTP01) Shutdown(ctx context.Context) error {
	timeout := 5 * time.Second
	if ctx != nil {
		if deadline, ok := ctx.Deadline(); ok {
			if rem := time.Until(deadline); rem > 0 && rem < timeout {
				timeout = rem
			}
		}
	}
	return h.proc.shutdown(timeout)
}

type isolatedTLSALPN01 struct {
	proc *standaloneProcess
}

func startIsolatedTLSALPN01(program string, prefixArgs []string, listen string) (*isolatedTLSALPN01, error) {
	proc, err := startStandaloneProcess(program, prefixArgs, "tls-alpn-01", listen)
	if err != nil {
		return nil, err
	}
	return &isolatedTLSALPN01{proc: proc}, nil
}

func (t *isolatedTLSALPN01) Addr() string { return t.proc.Addr() }

func (t *isolatedTLSALPN01) Present(domain string, cert tls.Certificate) (func(), error) {
	certPEM, keyPEM, err := encodeTLSCertificate(cert)
	if err != nil {
		return nil, err
	}
	if err := t.proc.call(standaloneCommand{
		Op:      "present",
		Domain:  domain,
		CertPEM: certPEM,
		KeyPEM:  keyPEM,
	}); err != nil {
		return nil, err
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = t.proc.call(standaloneCommand{Op: "revoke", Domain: domain})
		})
	}, nil
}

func (t *isolatedTLSALPN01) Shutdown() error {
	return t.proc.shutdown(5 * time.Second)
}

func encodeTLSCertificate(cert tls.Certificate) (string, string, error) {
	if len(cert.Certificate) == 0 || cert.PrivateKey == nil {
		return "", "", errors.New("tls-alpn-01 challenge certificate is incomplete")
	}
	var certPEM []byte
	for _, der := range cert.Certificate {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		return "", "", fmt.Errorf("marshal challenge private key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return string(certPEM), string(keyPEM), nil
}
