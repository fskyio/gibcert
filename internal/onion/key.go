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

package onion

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha512"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"gitfield.org/fsky/gibcert/internal/secrets"
	"gitfield.org/fsky/gibcert/internal/subenv"
)

const (
	torSecretKeyFile = "hs_ed25519_secret_key"
	torPublicKeyFile = "hs_ed25519_public_key"
	torHostnameFile  = "hostname"
	torHeaderLen     = 32
	torSecretKeyLen  = torHeaderLen + 64
	torPublicKeyLen  = torHeaderLen + 32
	keyCommandLimit  = 64 * 1024
)

var (
	torSecretKeyHeader = [torHeaderLen]byte{'=', '=', ' ', 'e', 'd', '2', '5', '5', '1', '9', 'v', '1', '-', 's', 'e', 'c', 'r', 'e', 't', ':', ' ', 't', 'y', 'p', 'e', '0', ' ', '=', '=', 0, 0, 0}
	torPublicKeyHeader = [torHeaderLen]byte{'=', '=', ' ', 'e', 'd', '2', '5', '5', '1', '9', 'v', '1', '-', 'p', 'u', 'b', 'l', 'i', 'c', ':', ' ', 't', 'y', 'p', 'e', '0', ' ', '=', '=', 0, 0, 0}
)

// Key holds a Tor v3 hidden service Ed25519 identity key (either loaded from
// Tor's expanded hs_ed25519_secret_key format or from a standard PKCS#8 PEM
// Ed25519 key). It implements crypto.Signer.
type Key struct {
	scalar [32]byte
	prefix [32]byte
	pub    ed25519.PublicKey
	addr   string
}

// NewKeyFromSeed constructs a Key from a standard 32-byte Ed25519 seed.
func NewKeyFromSeed(seed []byte) (*Key, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("invalid Ed25519 seed length %d", len(seed))
	}
	h := sha512.Sum512(seed)
	h[0] &= 248
	h[31] &= 63
	h[31] |= 64
	return NewKeyFromExpanded(h[:])
}

// NewKeyFromExpanded constructs a Key from a 64-byte Tor expanded Ed25519
// secret key (32-byte scalar || 32-byte hash prefix). The scalar is used
// without re-clamping to match Tor's hs_ed25519_secret_key handling.
func NewKeyFromExpanded(expanded []byte) (*Key, error) {
	if len(expanded) != 64 {
		return nil, fmt.Errorf("invalid expanded Ed25519 key length %d (want 64)", len(expanded))
	}
	k := &Key{}
	copy(k.scalar[:], expanded[:32])
	copy(k.prefix[:], expanded[32:64])
	k.pub = deriveExpandedPublicKey(k.scalar)
	addr, err := AddressFromPublicKey(k.pub)
	if err != nil {
		return nil, err
	}
	k.addr = addr
	return k, nil
}

// Public returns the 32-byte Ed25519 public key.
func (k *Key) Public() crypto.PublicKey {
	pub := make(ed25519.PublicKey, len(k.pub))
	copy(pub, k.pub)
	return pub
}

// PublicKeyBytes returns a copy of the 32-byte Ed25519 public key.
func (k *Key) PublicKeyBytes() ed25519.PublicKey {
	pub := make(ed25519.PublicKey, len(k.pub))
	copy(pub, k.pub)
	return pub
}

// Address returns the canonical lowercase "<56-char-v3>.onion" hostname.
func (k *Key) Address() string {
	return k.addr
}

// Sign signs msg with PureEd25519 (opts must have HashFunc() == 0).
func (k *Key) Sign(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != nil && opts.HashFunc() != crypto.Hash(0) {
		return nil, errors.New("ed25519: cannot sign hashed message")
	}
	return signExpanded(k.scalar, k.prefix, k.pub, msg)
}

// ParsePrivateKey parses a Tor v3 hidden service private key from either:
//   - Tor's 96-byte binary hs_ed25519_secret_key format, or
//   - a PKCS#8 PEM-encoded Ed25519 PRIVATE KEY.
func ParsePrivateKey(data []byte) (*Key, error) {
	if len(data) == torSecretKeyLen && bytes.Equal(data[:torHeaderLen], torSecretKeyHeader[:]) {
		return NewKeyFromExpanded(data[torHeaderLen:])
	}
	if block, _ := pem.Decode(data); block != nil {
		if block.Type != "PRIVATE KEY" {
			return nil, fmt.Errorf("unsupported PEM block type %q (want PRIVATE KEY)", block.Type)
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKCS#8 private key: %w", err)
		}
		edKey, ok := parsed.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("expected Ed25519 private key, got %T", parsed)
		}
		return NewKeyFromSeed(edKey.Seed())
	}
	return nil, errors.New("unrecognized .onion private key format (expected Tor hs_ed25519_secret_key or PKCS#8 Ed25519 PEM)")
}

// LoadFromHSDir loads hs_ed25519_secret_key from a Tor HiddenServiceDir and
// cross-checks hs_ed25519_public_key and hostname when present.
func LoadFromHSDir(dir string) (*Key, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("hs-dir %q: %w", dir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("hs-dir %q is not a directory", dir)
	}

	secretPath := filepath.Join(dir, torSecretKeyFile)
	raw, err := os.ReadFile(secretPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", secretPath, err)
	}
	key, err := ParsePrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", secretPath, err)
	}

	pubPath := filepath.Join(dir, torPublicKeyFile)
	if pubRaw, err := os.ReadFile(pubPath); err == nil {
		if len(pubRaw) != torPublicKeyLen || !bytes.Equal(pubRaw[:torHeaderLen], torPublicKeyHeader[:]) {
			return nil, fmt.Errorf("%s: invalid Tor hs_ed25519_public_key format", pubPath)
		}
		if !bytes.Equal(pubRaw[torHeaderLen:], key.pub) {
			return nil, fmt.Errorf("%s does not match %s", pubPath, secretPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read %s: %w", pubPath, err)
	}

	hostPath := filepath.Join(dir, torHostnameFile)
	if hostRaw, err := os.ReadFile(hostPath); err == nil {
		host := strings.ToLower(strings.TrimSpace(string(hostRaw)))
		if host != "" && host != key.addr {
			return nil, fmt.Errorf("%s (%s) does not match key address %s", hostPath, host, key.addr)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read %s: %w", hostPath, err)
	}

	return key, nil
}

// LoadFromSecretSource loads a hidden service key from a gibcert secret source
// without corrupting raw binary Tor keys via whitespace trimming.
func LoadFromSecretSource(ctx context.Context, src secrets.Source) (*Key, error) {
	raw, err := resolveRawSecret(ctx, src)
	if err != nil {
		return nil, err
	}
	return ParsePrivateKey(raw)
}

func resolveRawSecret(ctx context.Context, s secrets.Source) ([]byte, error) {
	switch {
	case s.Value != "":
		return []byte(s.Value), nil
	case s.File != "":
		b, err := os.ReadFile(s.File)
		if err != nil {
			return nil, fmt.Errorf("read key file %q: %w", s.File, err)
		}
		return b, nil
	case s.Env != "":
		v, ok := os.LookupEnv(s.Env)
		if !ok {
			return nil, fmt.Errorf("environment variable %q is not set", s.Env)
		}
		return []byte(v), nil
	case len(s.Command) > 0:
		return runRawSecretCommand(ctx, s.Command)
	case s.SystemdCredential != "":
		path, err := s.SystemdCredentialPath()
		if err != nil {
			return nil, err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read systemd credential %q: %w", s.SystemdCredential, err)
		}
		return b, nil
	default:
		return nil, errors.New("empty secret source")
	}
}

func runRawSecretCommand(ctx context.Context, argv []string) ([]byte, error) {
	if len(argv) == 0 {
		return nil, errors.New("empty secret command")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cctx, cancel := context.WithTimeout(ctx, secrets.DefaultCommandTimeout)
	defer cancel()

	var stdout limitedBytes
	stdout.limit = keyCommandLimit
	cmd := exec.CommandContext(cctx, argv[0], argv[1:]...)
	cmd.Env = subenv.SecretCommand()
	cmd.Stdout = &stdout
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		if errors.Is(cctx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("secret command timed out after %s", secrets.DefaultCommandTimeout)
		}
		return nil, fmt.Errorf("secret command %q failed: %w", argv[0], err)
	}
	if stdout.truncated {
		return nil, fmt.Errorf("secret command %q output exceeds %d bytes", argv[0], keyCommandLimit)
	}
	return stdout.buf.Bytes(), nil
}

type limitedBytes struct {
	limit     int
	truncated bool
	buf       bytes.Buffer
}

func (l *limitedBytes) Write(p []byte) (int, error) {
	rem := l.limit - l.buf.Len()
	if rem <= 0 {
		l.truncated = true
		return len(p), nil
	}
	if len(p) > rem {
		_, _ = l.buf.Write(p[:rem])
		l.truncated = true
		return len(p), nil
	}
	_, _ = l.buf.Write(p)
	return len(p), nil
}
