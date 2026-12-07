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

// Package ech implements TLS Encrypted Client Hello (ECH, RFC 9849) key
// generation, wire serialization, RFC 9934 PEM formatting, and rollover
// reconciliation.
package ech

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// ECHConfigVersion is the RFC 9849 ECHConfig version identifier (0xfe0d).
const ECHConfigVersion uint16 = 0xfe0d

// DefaultMaxNameLength is the default maximum_name_length baked into ECHConfig.
const DefaultMaxNameLength uint8 = 64

// CipherSuite identifies one HPKE (KDF, AEAD) pair inside an ECHConfig.
type CipherSuite struct {
	KDF  uint16
	AEAD uint16
}

// DefaultCipherSuites are the default HPKE cipher suites advertised in ECHConfig.
var DefaultCipherSuites = []CipherSuite{
	{KDF: 0x0001, AEAD: 0x0002}, // HKDF-SHA256, AES-256-GCM
	{KDF: 0x0001, AEAD: 0x0001}, // HKDF-SHA256, AES-128-GCM
	{KDF: 0x0001, AEAD: 0x0003}, // HKDF-SHA256, ChaCha20Poly1305
}

// Config is the decoded contents of one RFC 9849 ECHConfig.
type Config struct {
	Version       uint16
	ConfigID      uint8
	KEMID         uint16
	PublicKey     []byte
	CipherSuites  []CipherSuite
	MaxNameLength uint8
	PublicName    string
	Extensions    []byte
}

// KeyPair holds a generated or loaded ECH private key alongside its marshalled
// ECHConfig bytes (without the ECHConfigList 2-byte length prefix).
type KeyPair struct {
	ConfigID   uint8
	KEM        string
	KEMID      uint16
	PublicName string
	// PrivateKey is the RFC 9180 SerializePrivateKey byte encoding expected by
	// crypto/hpke and crypto/tls.EncryptedClientHelloKey.
	PrivateKey []byte
	// Config is the marshalled single ECHConfig (version + length + contents).
	Config []byte
}

// GenerateParams controls generation of one ECH keypair and ECHConfig.
type GenerateParams struct {
	PublicName    string
	MaxNameLength uint8
	KEM           string
	CipherSuites  []CipherSuite
	// AvoidConfigIDs lists config_id values already in use by live keys so the
	// newly generated key does not collide with them.
	AvoidConfigIDs []uint8
}

// ConfigList returns the RFC 9849 ECHConfigList wrapping kp.Config.
func (kp *KeyPair) ConfigList() ([]byte, error) {
	return MarshalConfigList(kp.Config)
}

// ConfigListBase64 returns the standard base64 encoding of the ECHConfigList
// suitable for DNS HTTPS/SVCB ech= parameters.
func (kp *KeyPair) ConfigListBase64() (string, error) {
	list, err := kp.ConfigList()
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(list), nil
}

// KEMByName returns the HPKE KEM and canonical name for a configured KEM string.
func KEMByName(name string) (hpke.KEM, string, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "x25519":
		return hpke.DHKEM(ecdh.X25519()), "x25519", nil
	case "p256":
		return hpke.DHKEM(ecdh.P256()), "p256", nil
	case "p384":
		return hpke.DHKEM(ecdh.P384()), "p384", nil
	case "mlkem768-x25519":
		return hpke.MLKEM768X25519(), "mlkem768-x25519", nil
	case "mlkem768-p256":
		return hpke.MLKEM768P256(), "mlkem768-p256", nil
	case "mlkem1024-p384":
		return hpke.MLKEM1024P384(), "mlkem1024-p384", nil
	case "mlkem768":
		return hpke.MLKEM768(), "mlkem768", nil
	case "mlkem1024":
		return hpke.MLKEM1024(), "mlkem1024", nil
	default:
		return nil, "", fmt.Errorf("unsupported ECH KEM %q (supported: x25519, p256, p384, mlkem768-x25519, mlkem768-p256, mlkem1024-p384, mlkem768, mlkem1024)", name)
	}
}

// KEMSupportsPKCS8PEM reports whether the named KEM can be serialized in the
// RFC 9934 PKCS#8 PRIVATE KEY PEM format.
func KEMSupportsPKCS8PEM(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "x25519", "p256", "p384":
		return true
	default:
		return false
	}
}

// KEMNameByID maps an HPKE KEM ID back to gibcert's canonical KEM name.
func KEMNameByID(id uint16) (string, error) {
	switch id {
	case hpke.DHKEM(ecdh.X25519()).ID():
		return "x25519", nil
	case hpke.DHKEM(ecdh.P256()).ID():
		return "p256", nil
	case hpke.DHKEM(ecdh.P384()).ID():
		return "p384", nil
	case hpke.MLKEM768X25519().ID():
		return "mlkem768-x25519", nil
	case hpke.MLKEM768P256().ID():
		return "mlkem768-p256", nil
	case hpke.MLKEM1024P384().ID():
		return "mlkem1024-p384", nil
	case hpke.MLKEM768().ID():
		return "mlkem768", nil
	case hpke.MLKEM1024().ID():
		return "mlkem1024", nil
	default:
		return "", fmt.Errorf("unsupported HPKE KEM ID 0x%04x", id)
	}
}

// ParseKDF parses a configured KDF name into its RFC 9180 KDF ID.
func ParseKDF(name string) (uint16, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "hkdf-sha256":
		return hpke.HKDFSHA256().ID(), nil
	case "hkdf-sha384":
		return hpke.HKDFSHA384().ID(), nil
	case "hkdf-sha512":
		return hpke.HKDFSHA512().ID(), nil
	default:
		return 0, fmt.Errorf("unsupported ECH KDF %q (supported: hkdf-sha256, hkdf-sha384, hkdf-sha512)", name)
	}
}

// ParseAEAD parses a configured AEAD name into its RFC 9180 AEAD ID.
func ParseAEAD(name string) (uint16, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "aes-128-gcm":
		return hpke.AES128GCM().ID(), nil
	case "aes-256-gcm":
		return hpke.AES256GCM().ID(), nil
	case "chacha20-poly1305":
		return hpke.ChaCha20Poly1305().ID(), nil
	default:
		return 0, fmt.Errorf("unsupported ECH AEAD %q (supported: aes-128-gcm, aes-256-gcm, chacha20-poly1305)", name)
	}
}

// FormatCipherSuite returns the canonical "<kdf>/<aead>" label for a suite.
func FormatCipherSuite(cs CipherSuite) string {
	kdf := fmt.Sprintf("0x%04x", cs.KDF)
	switch cs.KDF {
	case 0x0001:
		kdf = "hkdf-sha256"
	case 0x0002:
		kdf = "hkdf-sha384"
	case 0x0003:
		kdf = "hkdf-sha512"
	}
	aead := fmt.Sprintf("0x%04x", cs.AEAD)
	switch cs.AEAD {
	case 0x0001:
		aead = "aes-128-gcm"
	case 0x0002:
		aead = "aes-256-gcm"
	case 0x0003:
		aead = "chacha20-poly1305"
	}
	return kdf + "/" + aead
}

// Generate creates a fresh ECH HPKE keypair and its RFC 9849 ECHConfig.
func Generate(params GenerateParams) (*KeyPair, error) {
	publicName := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(params.PublicName), "."))
	if err := ValidatePublicName(publicName); err != nil {
		return nil, err
	}
	maxLen := params.MaxNameLength
	if maxLen == 0 {
		maxLen = DefaultMaxNameLength
	}
	kem, kemName, err := KEMByName(params.KEM)
	if err != nil {
		return nil, err
	}
	suites := params.CipherSuites
	if len(suites) == 0 {
		suites = DefaultCipherSuites
	}
	configID, err := pickConfigID(params.AvoidConfigIDs)
	if err != nil {
		return nil, err
	}

	var privBytes, pubBytes []byte
	switch kemName {
	case "x25519":
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate x25519 ECH key: %w", err)
		}
		hk, err := hpke.NewDHKEMPrivateKey(k)
		if err != nil {
			return nil, err
		}
		privBytes, err = hk.Bytes()
		if err != nil {
			return nil, err
		}
		pubBytes = hk.PublicKey().Bytes()
	case "p256":
		k, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate p256 ECH key: %w", err)
		}
		hk, err := hpke.NewDHKEMPrivateKey(k)
		if err != nil {
			return nil, err
		}
		privBytes, err = hk.Bytes()
		if err != nil {
			return nil, err
		}
		pubBytes = hk.PublicKey().Bytes()
	case "p384":
		k, err := ecdh.P384().GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate p384 ECH key: %w", err)
		}
		hk, err := hpke.NewDHKEMPrivateKey(k)
		if err != nil {
			return nil, err
		}
		privBytes, err = hk.Bytes()
		if err != nil {
			return nil, err
		}
		pubBytes = hk.PublicKey().Bytes()
	default:
		hk, err := kem.GenerateKey()
		if err != nil {
			return nil, fmt.Errorf("generate %s ECH key: %w", kemName, err)
		}
		privBytes, err = hk.Bytes()
		if err != nil {
			return nil, err
		}
		pubBytes = hk.PublicKey().Bytes()
	}

	cfgBytes, err := MarshalConfig(Config{
		Version:       ECHConfigVersion,
		ConfigID:      configID,
		KEMID:         kem.ID(),
		PublicKey:     pubBytes,
		CipherSuites:  suites,
		MaxNameLength: maxLen,
		PublicName:    publicName,
	})
	if err != nil {
		return nil, err
	}
	return &KeyPair{
		ConfigID:   configID,
		KEM:        kemName,
		KEMID:      kem.ID(),
		PublicName: publicName,
		PrivateKey: privBytes,
		Config:     cfgBytes,
	}, nil
}

// ValidatePublicName checks that name is a valid RFC 9849 public_name (an LDH
// DNS hostname without leading/trailing dots, wildcards, or underscores).
func ValidatePublicName(name string) error {
	if name == "" || len(name) > 255 {
		return fmt.Errorf("invalid ECH public-name %q: length must be 1..255", name)
	}
	if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") {
		return fmt.Errorf("invalid ECH public-name %q: must not start or end with '.'", name)
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return fmt.Errorf("invalid ECH public-name %q: label length must be 1..63", name)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("invalid ECH public-name %q: label %q must not start or end with '-'", name, label)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-'
			if !ok {
				return fmt.Errorf("invalid ECH public-name %q: invalid character %q", name, c)
			}
		}
	}
	return nil
}

// MarshalConfig encodes one RFC 9849 ECHConfig.
func MarshalConfig(cfg Config) ([]byte, error) {
	version := cfg.Version
	if version == 0 {
		version = ECHConfigVersion
	}
	if len(cfg.PublicKey) == 0 || len(cfg.PublicKey) > 65535 {
		return nil, fmt.Errorf("ech: invalid public key length %d", len(cfg.PublicKey))
	}
	if len(cfg.CipherSuites) == 0 || len(cfg.CipherSuites)*4 > 65532 {
		return nil, fmt.Errorf("ech: invalid cipher suite count %d", len(cfg.CipherSuites))
	}
	if cfg.MaxNameLength == 0 {
		return nil, fmt.Errorf("ech: maximum_name_length must be in 1..255")
	}
	pubName := strings.TrimSuffix(cfg.PublicName, ".")
	if err := ValidatePublicName(pubName); err != nil {
		return nil, err
	}
	if len(cfg.Extensions) > 65535 {
		return nil, fmt.Errorf("ech: extensions exceed 65535 bytes")
	}

	var body []byte
	body = append(body, cfg.ConfigID)
	body = binary.BigEndian.AppendUint16(body, cfg.KEMID)
	body = binary.BigEndian.AppendUint16(body, uint16(len(cfg.PublicKey)))
	body = append(body, cfg.PublicKey...)
	body = binary.BigEndian.AppendUint16(body, uint16(len(cfg.CipherSuites)*4))
	for _, cs := range cfg.CipherSuites {
		body = binary.BigEndian.AppendUint16(body, cs.KDF)
		body = binary.BigEndian.AppendUint16(body, cs.AEAD)
	}
	body = append(body, cfg.MaxNameLength)
	body = append(body, byte(len(pubName)))
	body = append(body, pubName...)
	body = binary.BigEndian.AppendUint16(body, uint16(len(cfg.Extensions)))
	body = append(body, cfg.Extensions...)

	if len(body) > 65535 {
		return nil, fmt.Errorf("ech: ECHConfigContents exceeds 65535 bytes")
	}
	out := make([]byte, 0, 4+len(body))
	out = binary.BigEndian.AppendUint16(out, version)
	out = binary.BigEndian.AppendUint16(out, uint16(len(body)))
	out = append(out, body...)
	return out, nil
}

// ParseConfig decodes a single RFC 9849 ECHConfig.
func ParseConfig(raw []byte) (Config, error) {
	if len(raw) < 4 {
		return Config{}, fmt.Errorf("ech: truncated ECHConfig header")
	}
	version := binary.BigEndian.Uint16(raw[0:2])
	length := int(binary.BigEndian.Uint16(raw[2:4]))
	if version != ECHConfigVersion {
		return Config{}, fmt.Errorf("ech: unsupported ECHConfig version 0x%04x", version)
	}
	if len(raw) != 4+length {
		return Config{}, fmt.Errorf("ech: ECHConfig length mismatch (%d != %d)", len(raw)-4, length)
	}
	b := raw[4:]
	off := 0
	if off+5 > len(b) {
		return Config{}, fmt.Errorf("ech: truncated HpkeKeyConfig")
	}
	configID := b[off]
	off++
	kemID := binary.BigEndian.Uint16(b[off : off+2])
	off += 2
	pubLen := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	if pubLen == 0 || off+pubLen+2 > len(b) {
		return Config{}, fmt.Errorf("ech: truncated public key")
	}
	pubKey := append([]byte(nil), b[off:off+pubLen]...)
	off += pubLen
	suitesLen := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	if suitesLen == 0 || suitesLen%4 != 0 || off+suitesLen+2 > len(b) {
		return Config{}, fmt.Errorf("ech: invalid cipher suites")
	}
	suites := make([]CipherSuite, suitesLen/4)
	for i := range suites {
		suites[i] = CipherSuite{
			KDF:  binary.BigEndian.Uint16(b[off : off+2]),
			AEAD: binary.BigEndian.Uint16(b[off+2 : off+4]),
		}
		off += 4
	}
	maxNameLen := b[off]
	off++
	nameLen := int(b[off])
	off++
	if nameLen == 0 || off+nameLen+2 > len(b) {
		return Config{}, fmt.Errorf("ech: invalid public_name")
	}
	pubName := string(b[off : off+nameLen])
	off += nameLen
	extLen := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	if off+extLen != len(b) {
		return Config{}, fmt.Errorf("ech: invalid extensions length")
	}
	var exts []byte
	if extLen > 0 {
		exts = append([]byte(nil), b[off:off+extLen]...)
	}
	return Config{
		Version:       version,
		ConfigID:      configID,
		KEMID:         kemID,
		PublicKey:     pubKey,
		CipherSuites:  suites,
		MaxNameLength: maxNameLen,
		PublicName:    pubName,
		Extensions:    exts,
	}, nil
}

// MarshalConfigList encodes one or more marshalled ECHConfigs into an RFC 9849
// ECHConfigList.
func MarshalConfigList(configs ...[]byte) ([]byte, error) {
	total := 0
	for _, c := range configs {
		if len(c) < 4 {
			return nil, fmt.Errorf("ech: empty or truncated ECHConfig in list")
		}
		total += len(c)
	}
	if total == 0 || total > 65535 {
		return nil, fmt.Errorf("ech: ECHConfigList length %d out of range", total)
	}
	out := make([]byte, 0, 2+total)
	out = binary.BigEndian.AppendUint16(out, uint16(total))
	for _, c := range configs {
		out = append(out, c...)
	}
	return out, nil
}

// ParseConfigList splits an RFC 9849 ECHConfigList into raw ECHConfig entries.
func ParseConfigList(raw []byte) ([][]byte, error) {
	if len(raw) < 2 {
		return nil, fmt.Errorf("ech: truncated ECHConfigList header")
	}
	total := int(binary.BigEndian.Uint16(raw[0:2]))
	if total == 0 || len(raw) != 2+total {
		return nil, fmt.Errorf("ech: ECHConfigList length mismatch (%d != %d)", len(raw)-2, total)
	}
	var out [][]byte
	for off := 2; off < len(raw); {
		if off+4 > len(raw) {
			return nil, fmt.Errorf("ech: truncated ECHConfig entry in list")
		}
		itemLen := int(binary.BigEndian.Uint16(raw[off+2 : off+4]))
		if off+4+itemLen > len(raw) {
			return nil, fmt.Errorf("ech: ECHConfig entry exceeds list length")
		}
		out = append(out, append([]byte(nil), raw[off:off+4+itemLen]...))
		off += 4 + itemLen
	}
	return out, nil
}

// JSONKeyEntry is one entry in the structured JSON deploy format, matching the
// fields expected by Go's crypto/tls.EncryptedClientHelloKey.
type JSONKeyEntry struct {
	ConfigID    uint8  `json:"config_id"`
	PublicName  string `json:"public_name"`
	KEM         string `json:"kem"`
	KEMID       uint16 `json:"kem_id"`
	Config      string `json:"config"`
	ConfigList  string `json:"config_list"`
	PrivateKey  string `json:"private_key"`
	SendAsRetry bool   `json:"send_as_retry"`
}

// MarshalJSONBundle encodes active and optional retiring ECH keys as a
// formatted JSON array suitable for Go crypto/tls services and custom loaders.
func MarshalJSONBundle(active *KeyPair, retiring ...*KeyPair) ([]byte, error) {
	if active == nil {
		return nil, fmt.Errorf("ech: active key is required for JSON bundle")
	}
	entries := make([]JSONKeyEntry, 0, 1+len(retiring))
	add := func(kp *KeyPair, retry bool) error {
		list, err := kp.ConfigList()
		if err != nil {
			return err
		}
		entries = append(entries, JSONKeyEntry{
			ConfigID:    kp.ConfigID,
			PublicName:  kp.PublicName,
			KEM:         kp.KEM,
			KEMID:       kp.KEMID,
			Config:      base64.StdEncoding.EncodeToString(kp.Config),
			ConfigList:  base64.StdEncoding.EncodeToString(list),
			PrivateKey:  base64.StdEncoding.EncodeToString(kp.PrivateKey),
			SendAsRetry: retry,
		})
		return nil
	}
	if err := add(active, true); err != nil {
		return nil, err
	}
	for _, r := range retiring {
		if r == nil {
			continue
		}
		if err := add(r, false); err != nil {
			return nil, err
		}
	}
	raw, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func pickConfigID(avoid []uint8) (uint8, error) {
	var b [1]byte
	for attempt := 0; attempt < 64; attempt++ {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, fmt.Errorf("generate ECH config_id: %w", err)
		}
		if !slices.Contains(avoid, b[0]) {
			return b[0], nil
		}
	}
	for id := 0; id < 256; id++ {
		if !slices.Contains(avoid, uint8(id)) {
			return uint8(id), nil
		}
	}
	return 0, fmt.Errorf("no unused ECH config_id available")
}
