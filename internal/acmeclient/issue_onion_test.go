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

package acmeclient

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"gitfield.org/fsky/gibcert/internal/acme"
	"gitfield.org/fsky/gibcert/internal/config"
	"gitfield.org/fsky/gibcert/internal/onion"
)

type mockOnionServerOpts struct {
	inBandOnionCAARequired bool
	enforceOnionCAA        bool // fail finalize with onionCAARequired if onionCAA absent
	challengeType          string
	offerAuthKey           bool
	failAuthz              bool
}

type mockOnionServerState struct {
	mu               sync.Mutex
	challengeCSRs    map[string][]byte
	finalizeOnionCAA map[string]acme.OnionCAA
	finalizeCSR      *x509.CertificateRequest
	finalizeAttempts int
	downloaded       bool
	orderIdentifiers []acme.Identifier
}

func makeTestTorHSDir(t *testing.T) (dir string, key *onion.Key) {
	t.Helper()
	var seed [ed25519.SeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		t.Fatal(err)
	}
	h := sha512.Sum512(seed[:])
	h[0] &= 248
	h[31] &= 63
	h[31] |= 64
	k, err := onion.NewKeyFromExpanded(h[:])
	if err != nil {
		t.Fatal(err)
	}
	dir = t.TempDir()
	header := []byte("== ed25519v1-secret: type0 ==\x00\x00\x00")
	if err := os.WriteFile(filepath.Join(dir, "hs_ed25519_secret_key"), append(header, h[:]...), 0o600); err != nil {
		t.Fatal(err)
	}
	pubHeader := []byte("== ed25519v1-public: type0 ==\x00\x00\x00")
	if err := os.WriteFile(filepath.Join(dir, "hs_ed25519_public_key"), append(pubHeader, k.PublicKeyBytes()...), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "hostname"), []byte(k.Address()+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir, k
}

func startMockRFC9799Server(t *testing.T, opts mockOnionServerOpts) (*httptest.Server, *Client, *mockOnionServerState) {
	t.Helper()
	if opts.challengeType == "" {
		opts.challengeType = acme.ChallengeTypeOnionCSR01
	}
	state := &mockOnionServerState{
		challengeCSRs: map[string][]byte{},
	}

	type authzRecord struct {
		id       acme.Identifier
		wildcard bool
		nonce    string
		status   string
		errProb  *acme.Problem
	}
	var authzs []*authzRecord
	var certPEM []byte
	var srv *httptest.Server

	decodeJWS := func(r *http.Request) ([]byte, error) {
		var env struct {
			Payload string `json:"payload"`
		}
		if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
			return nil, err
		}
		if env.Payload == "" {
			return nil, nil
		}
		return base64.RawURLEncoding.DecodeString(env.Payload)
	}

	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "test-nonce")
		switch {
		case r.URL.Path == "/directory":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"newNonce":   srv.URL + "/new-nonce",
				"newAccount": srv.URL + "/new-account",
				"newOrder":   srv.URL + "/new-order",
				"revokeCert": srv.URL + "/revoke",
				"keyChange":  srv.URL + "/key-change",
				"meta": map[string]any{
					"inBandOnionCAARequired": opts.inBandOnionCAARequired,
				},
			})

		case r.URL.Path == "/new-nonce":
			w.WriteHeader(http.StatusOK)

		case r.URL.Path == "/new-order":
			payload, err := decodeJWS(r)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			var req struct {
				Identifiers []acme.Identifier `json:"identifiers"`
			}
			if err := json.Unmarshal(payload, &req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			state.mu.Lock()
			state.orderIdentifiers = req.Identifiers
			authzs = nil
			var authzURLs []string
			for i, id := range req.Identifiers {
				val := id.Value
				wc := false
				if strings.HasPrefix(val, "*.") {
					wc = true
					val = val[2:]
				}
				nonceRaw := make([]byte, 12)
				_, _ = rand.Read(nonceRaw)
				authzs = append(authzs, &authzRecord{
					id:       acme.Identifier{Type: id.Type, Value: val},
					wildcard: wc,
					nonce:    base64.StdEncoding.EncodeToString(nonceRaw),
					status:   acme.StatusPending,
				})
				authzURLs = append(authzURLs, fmt.Sprintf("%s/authz/%d", srv.URL, i))
			}
			state.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Location", srv.URL+"/order/1")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(acme.Order{
				Status:         acme.StatusPending,
				Identifiers:    req.Identifiers,
				Authorizations: authzURLs,
				Finalize:       srv.URL + "/finalize",
			})

		case strings.HasPrefix(r.URL.Path, "/authz/"):
			idx, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/authz/"))
			state.mu.Lock()
			rec := authzs[idx]
			chal := acme.Challenge{
				Type:   opts.challengeType,
				URL:    fmt.Sprintf("%s/chall/%d", srv.URL, idx),
				Status: rec.status,
				Error:  rec.errProb,
			}
			if opts.challengeType == acme.ChallengeTypeOnionCSR01 {
				chal.Nonce = rec.nonce
			} else {
				chal.Token = fmt.Sprintf("tok-%d", idx)
			}
			if opts.offerAuthKey {
				chal.AuthKey = json.RawMessage(`{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`)
			}
			resp := acme.Authorization{
				Identifier: rec.id,
				Wildcard:   rec.wildcard,
				Status:     rec.status,
				Challenges: []acme.Challenge{chal},
			}
			state.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)

		case strings.HasPrefix(r.URL.Path, "/chall/"):
			idx, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/chall/"))
			payload, err := decodeJWS(r)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			state.mu.Lock()
			rec := authzs[idx]
			if opts.failAuthz {
				rec.status = acme.StatusInvalid
				rec.errProb = &acme.Problem{
					Type:   acme.ProblemTypeConnection,
					Status: http.StatusBadRequest,
					Detail: "unable to reach hidden service",
				}
			} else if opts.challengeType == acme.ChallengeTypeOnionCSR01 {
				var body struct {
					CSR string `json:"csr"`
				}
				if err := json.Unmarshal(payload, &body); err != nil {
					state.mu.Unlock()
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				csrDER, err := base64.RawURLEncoding.DecodeString(body.CSR)
				if err != nil {
					state.mu.Unlock()
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				if err := verifyOnionChallengeCSR(csrDER, rec.id.Value, rec.nonce); err != nil {
					rec.status = acme.StatusInvalid
					rec.errProb = &acme.Problem{
						Type:   acme.ProblemTypeBadCSR,
						Status: http.StatusBadRequest,
						Detail: err.Error(),
					}
				} else {
					state.challengeCSRs[rec.id.Value] = csrDER
					rec.status = acme.StatusValid
				}
			} else {
				rec.status = acme.StatusValid
			}
			status := rec.status
			errProb := rec.errProb
			state.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(acme.Challenge{
				Type:   opts.challengeType,
				URL:    srv.URL + r.URL.Path,
				Status: status,
				Error:  errProb,
			})

		case r.URL.Path == "/finalize":
			payload, err := decodeJWS(r)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			var body struct {
				CSR      string                   `json:"csr"`
				OnionCAA map[string]acme.OnionCAA `json:"onionCAA"`
			}
			if err := json.Unmarshal(payload, &body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			state.mu.Lock()
			state.finalizeAttempts++
			if (opts.inBandOnionCAARequired || opts.enforceOnionCAA) && len(body.OnionCAA) == 0 {
				state.mu.Unlock()
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(acme.Problem{
					Type:   acme.ProblemTypeOnionCAARequired,
					Status: http.StatusBadRequest,
					Detail: "in-band onionCAA is required",
				})
				return
			}
			state.finalizeOnionCAA = body.OnionCAA
			csrDER, err := base64.RawURLEncoding.DecodeString(body.CSR)
			if err != nil {
				state.mu.Unlock()
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			csr, err := x509.ParseCertificateRequest(csrDER)
			if err != nil {
				state.mu.Unlock()
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			state.finalizeCSR = csr
			certPEM = issueResponseChain(t, csr, "")
			state.mu.Unlock()

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(acme.Order{
				Status:      acme.StatusValid,
				Certificate: srv.URL + "/cert/1",
			})

		case r.URL.Path == "/cert/1":
			state.mu.Lock()
			state.downloaded = true
			pemCopy := append([]byte(nil), certPEM...)
			state.mu.Unlock()
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			_, _ = w.Write(pemCopy)

		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	acctKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{
		acme:    newACMEClient(srv.URL+"/directory", srv.Client()),
		account: acme.Account{PrivateKey: acctKey, Location: srv.URL + "/acct/1"},
	}
	return srv, client, state
}

func verifyOnionChallengeCSR(csrDER []byte, identifier, caNonceB64 string) error {
	parsedCSR, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return fmt.Errorf("parse CSR: %w", err)
	}
	if err := parsedCSR.CheckSignature(); err != nil {
		return fmt.Errorf("CSR signature: %w", err)
	}
	pub, ok := parsedCSR.PublicKey.(ed25519.PublicKey)
	if !ok {
		return fmt.Errorf("CSR public key is %T, want ed25519.PublicKey", parsedCSR.PublicKey)
	}
	parsedName, err := onion.ParseName(identifier)
	if err != nil {
		return err
	}
	if !bytes.Equal(pub, parsedName.PublicKey) {
		return fmt.Errorf("CSR pubkey does not match %s", identifier)
	}
	wantCANonce, err := base64.StdEncoding.DecodeString(caNonceB64)
	if err != nil {
		return err
	}

	var outer struct {
		TBS struct {
			Version    int
			Subject    asn1.RawValue
			SPKI       asn1.RawValue
			Attributes []struct {
				Type   asn1.ObjectIdentifier
				Values [][]byte `asn1:"set"`
			} `asn1:"tag:0"`
		}
		SigAlg asn1.RawValue
		Sig    asn1.BitString
	}
	if _, err := asn1.Unmarshal(csrDER, &outer); err != nil {
		return err
	}
	oidCA := asn1.ObjectIdentifier{2, 23, 140, 41}
	oidApp := asn1.ObjectIdentifier{2, 23, 140, 42}
	var gotCA, gotApp []byte
	for _, a := range outer.TBS.Attributes {
		if a.Type.Equal(oidCA) && len(a.Values) == 1 {
			gotCA = a.Values[0]
		}
		if a.Type.Equal(oidApp) && len(a.Values) == 1 {
			gotApp = a.Values[0]
		}
	}
	if !bytes.Equal(gotCA, wantCANonce) {
		return fmt.Errorf("caSigningNonce mismatch")
	}
	if len(gotApp) < 8 {
		return fmt.Errorf("applicantSigningNonce too short (%d bytes)", len(gotApp))
	}
	return nil
}

func verifyInBandOnionCAA(t *testing.T, entry acme.OnionCAA, key *onion.Key, wantCAA *string) {
	t.Helper()
	if wantCAA == nil {
		if entry.CAA != nil {
			t.Fatalf("onionCAA.caa = %q, want nil", *entry.CAA)
		}
	} else {
		if entry.CAA == nil || *entry.CAA != *wantCAA {
			t.Fatalf("onionCAA.caa = %v, want %q", entry.CAA, *wantCAA)
		}
	}
	now := time.Now().Unix()
	if entry.Expiry <= now || entry.Expiry > now+8*3600 {
		t.Fatalf("onionCAA.expiry = %d, want within (now, now+8h]", entry.Expiry)
	}
	sig, err := base64.RawURLEncoding.DecodeString(entry.Signature)
	if err != nil {
		t.Fatalf("decode onionCAA signature: %v", err)
	}
	caaText := ""
	if entry.CAA != nil {
		caaText = *entry.CAA
	}
	payload := "onion-caa|" + strconv.FormatInt(entry.Expiry, 10) + "|" + caaText
	if !ed25519.Verify(key.PublicKeyBytes(), []byte(payload), sig) {
		t.Fatal("onionCAA signature verification failed")
	}
}

func TestIssueOnionCSR01WildcardSubdomainAndExplicitInBandCAA(t *testing.T) {
	hsDir, key := makeTestTorHSDir(t)
	root := key.Address()
	// Subdomain "www.<56-char>.onion" is 66 chars (> 64-byte X.509 CN limit).
	names := []string{"www." + root, root, "*." + root}

	_, client, state := startMockRFC9799Server(t, mockOnionServerOpts{
		inBandOnionCAARequired: true,
	})
	store, cert := seedIssueState(t, "my-onion")
	cert.Names = names
	cert.Challenge = config.ChallengeSpec{Type: acme.ChallengeTypeOnionCSR01}
	cert.Onion = &config.OnionSpec{
		HSDirs: []string{hsDir},
		CAA: []config.OnionCAARecord{
			{Flags: 128, Tag: "issue", Value: "ca.example;validationmethods=onion-csr-01"},
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := Issue(ctx, client, cert, store, &config.Config{}, IssueOptions{Out: io.Discard}); err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if !state.downloaded {
		t.Fatal("certificate was not downloaded")
	}
	if state.finalizeCSR == nil {
		t.Fatal("finalize CSR not recorded")
	}
	if state.finalizeCSR.Subject.CommonName != "" {
		t.Fatalf("finalize CSR CommonName = %q, want empty when names[0] exceeds 64 bytes", state.finalizeCSR.Subject.CommonName)
	}
	entry, ok := state.finalizeOnionCAA[root]
	if !ok {
		t.Fatalf("onionCAA missing key %s (got %+v)", root, state.finalizeOnionCAA)
	}
	wantCAA := `caa 128 issue "ca.example;validationmethods=onion-csr-01"`
	verifyInBandOnionCAA(t, entry, key, &wantCAA)
}

func TestIssueOnionMultiServiceAndNullInBandCAARetry(t *testing.T) {
	hsDir1, key1 := makeTestTorHSDir(t)
	hsDir2, key2 := makeTestTorHSDir(t)

	// Server omits meta.inBandOnionCAARequired, but enforces onionCAA at finalize.
	_, client, state := startMockRFC9799Server(t, mockOnionServerOpts{
		inBandOnionCAARequired: false,
		enforceOnionCAA:        true,
	})
	store, cert := seedIssueState(t, "multi-onion")
	cert.Names = []string{key1.Address(), key2.Address()}
	cert.Challenge = config.ChallengeSpec{Type: acme.ChallengeTypeOnionCSR01}
	cert.Onion = &config.OnionSpec{
		HSDirs: []string{hsDir1, hsDir2},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := Issue(ctx, client, cert, store, &config.Config{}, IssueOptions{Out: io.Discard}); err != nil {
		t.Fatalf("Issue multi-onion: %v", err)
	}
	if state.finalizeAttempts != 2 {
		t.Fatalf("finalizeAttempts = %d, want 2 (initial + onionCAARequired retry)", state.finalizeAttempts)
	}
	verifyInBandOnionCAA(t, state.finalizeOnionCAA[key1.Address()], key1, nil)
	verifyInBandOnionCAA(t, state.finalizeOnionCAA[key2.Address()], key2, nil)
}

func TestIssueOnionHTTP01RequiresKeyWhenCAEnforcesInBandCAA(t *testing.T) {
	_, key := makeTestTorHSDir(t)
	_, client, _ := startMockRFC9799Server(t, mockOnionServerOpts{
		inBandOnionCAARequired: true,
		challengeType:          acme.ChallengeTypeHTTP01,
	})
	store, cert := seedIssueState(t, "http-onion")
	cert.Names = []string{key.Address()}
	cert.Challenge = config.ChallengeSpec{Type: acme.ChallengeTypeHTTP01, Webroot: t.TempDir()}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := Issue(ctx, client, cert, store, &config.Config{}, IssueOptions{Out: io.Discard})
	if err == nil || !strings.Contains(err.Error(), "in-band onionCAA required") {
		t.Fatalf("Issue err = %v, want in-band onionCAA required error", err)
	}
}

func TestIssueOnionAuthKeyHintOnFailure(t *testing.T) {
	hsDir, key := makeTestTorHSDir(t)
	_, client, _ := startMockRFC9799Server(t, mockOnionServerOpts{
		offerAuthKey: true,
		failAuthz:    true,
	})
	store, cert := seedIssueState(t, "private-onion")
	cert.Names = []string{key.Address()}
	cert.Challenge = config.ChallengeSpec{Type: acme.ChallengeTypeOnionCSR01}
	cert.Onion = &config.OnionSpec{HSDirs: []string{hsDir}}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := Issue(ctx, client, cert, store, &config.Config{}, IssueOptions{Out: io.Discard})
	if err == nil || !strings.Contains(err.Error(), "authKey") {
		t.Fatalf("Issue err = %v, want authKey hint", err)
	}
}

func TestHTTPClientForProxyRoutesOnionOverSOCKS5h(t *testing.T) {
	// Start a local plain HTTP ACME directory backend.
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"newNonce":   "http://acme.test.onion/nonce",
			"newAccount": "http://acme.test.onion/acct",
			"newOrder":   "http://acme.test.onion/order",
			"revokeCert": "http://acme.test.onion/revoke",
			"keyChange":  "http://acme.test.onion/key",
			"meta": map[string]any{
				"inBandOnionCAARequired": true,
			},
		})
	}))
	defer backend.Close()
	backendAddr := backend.Listener.Addr().String()

	// Start a minimal RFC 1928 SOCKS5 server that records the requested
	// DOMAINNAME target and tunnels it to backendAddr.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var targetMu sync.Mutex
	var gotTarget string
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				// Method negotiation: VER, NMETHODS, METHODS...
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 5 {
					return
				}
				methods := make([]byte, hdr[1])
				if _, err := io.ReadFull(c, methods); err != nil {
					return
				}
				_, _ = c.Write([]byte{5, 0}) // NO AUTH

				// CONNECT request: VER, CMD, RSV, ATYP
				req := make([]byte, 4)
				if _, err := io.ReadFull(c, req); err != nil || req[0] != 5 || req[1] != 1 || req[3] != 3 {
					return
				}
				var lenBuf [1]byte
				if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
					return
				}
				host := make([]byte, lenBuf[0])
				if _, err := io.ReadFull(c, host); err != nil {
					return
				}
				var portBuf [2]byte
				if _, err := io.ReadFull(c, portBuf[:]); err != nil {
					return
				}
				port := binary.BigEndian.Uint16(portBuf[:])
				targetMu.Lock()
				gotTarget = fmt.Sprintf("%s:%d", string(host), port)
				targetMu.Unlock()

				up, err := net.Dial("tcp", backendAddr)
				if err != nil {
					return
				}
				defer up.Close()
				// Reply succeeded with bound 0.0.0.0:0.
				_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})

				var wg sync.WaitGroup
				wg.Add(2)
				go func() { defer wg.Done(); _, _ = io.Copy(up, c) }()
				go func() { defer wg.Done(); _, _ = io.Copy(c, up) }()
				wg.Wait()
			}(conn)
		}
	}()

	httpClient, err := HTTPClientForProxy("socks5h://" + ln.Addr().String())
	if err != nil {
		t.Fatalf("HTTPClientForProxy: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	meta, err := FetchDirectoryMetaWithClient(ctx, "http://acme.5anebu2glyc235wbbop3m2ukzlaptpkq333vdtdvcjpigyb7x2i2m2qd.onion/directory", httpClient)
	if err != nil {
		t.Fatalf("FetchDirectoryMetaWithClient over socks5h: %v", err)
	}
	if !meta.InBandOnionCAARequired {
		t.Fatal("InBandOnionCAARequired = false, want true")
	}
	targetMu.Lock()
	target := gotTarget
	targetMu.Unlock()
	const wantTarget = "acme.5anebu2glyc235wbbop3m2ukzlaptpkq333vdtdvcjpigyb7x2i2m2qd.onion:80"
	if target != wantTarget {
		t.Fatalf("SOCKS5 requested target = %q, want %q", target, wantTarget)
	}
}
