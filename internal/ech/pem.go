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

package ech

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hpke"
	"crypto/x509"
	"encoding/pem"
	"fmt"
)

const (
	pemTypePrivateKey = "PRIVATE KEY"
	pemTypeECHConfig  = "ECHCONFIG"
)

// MarshalPEM encodes kp into RFC 9934 PEM format: one PKCS#8 PRIVATE KEY block
// followed by one ECHCONFIG block carrying the ECHConfigList.
func MarshalPEM(kp *KeyPair) ([]byte, error) {
	if kp == nil {
		return nil, fmt.Errorf("ech: nil keypair")
	}
	pkcs8, err := marshalPrivateKeyPKCS8(kp.KEM, kp.PrivateKey)
	if err != nil {
		return nil, err
	}
	configList, err := kp.ConfigList()
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := pem.Encode(&out, &pem.Block{Type: pemTypePrivateKey, Bytes: pkcs8}); err != nil {
		return nil, err
	}
	if err := pem.Encode(&out, &pem.Block{Type: pemTypeECHConfig, Bytes: configList}); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// MarshalConfigPEM encodes an ECHConfigList as a public ECHCONFIG PEM block.
func MarshalConfigPEM(configList []byte) ([]byte, error) {
	if _, err := ParseConfigList(configList); err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: pemTypeECHConfig, Bytes: configList}), nil
}

// ParsePEM decodes an RFC 9934 ECH PEM file (one PKCS#8 PRIVATE KEY block and
// one ECHCONFIG block) and verifies that the private key matches the ECHConfig
// public key.
func ParsePEM(data []byte) (*KeyPair, error) {
	var keyDER, listDER []byte
	rest := data
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = next
		switch block.Type {
		case pemTypePrivateKey:
			if keyDER != nil {
				return nil, fmt.Errorf("ech pem: multiple PRIVATE KEY blocks")
			}
			keyDER = block.Bytes
		case pemTypeECHConfig:
			if listDER != nil {
				return nil, fmt.Errorf("ech pem: multiple ECHCONFIG blocks")
			}
			listDER = block.Bytes
		}
	}
	if keyDER == nil {
		return nil, fmt.Errorf("ech pem: missing PRIVATE KEY block")
	}
	if listDER == nil {
		return nil, fmt.Errorf("ech pem: missing ECHCONFIG block")
	}
	parsedKey, err := x509.ParsePKCS8PrivateKey(keyDER)
	if err != nil {
		return nil, fmt.Errorf("ech pem: parse PKCS#8 private key: %w", err)
	}
	var ecdhKey *ecdh.PrivateKey
	switch k := parsedKey.(type) {
	case *ecdh.PrivateKey:
		ecdhKey = k
	case *ecdsa.PrivateKey:
		ecdhKey, err = k.ECDH()
		if err != nil {
			return nil, fmt.Errorf("ech pem: convert ECDSA key to ECDH: %w", err)
		}
	default:
		return nil, fmt.Errorf("ech pem: unsupported PKCS#8 key type %T", parsedKey)
	}
	hpkeKey, err := hpke.NewDHKEMPrivateKey(ecdhKey)
	if err != nil {
		return nil, fmt.Errorf("ech pem: convert HPKE key: %w", err)
	}
	privBytes, err := hpkeKey.Bytes()
	if err != nil {
		return nil, err
	}
	pubBytes := hpkeKey.PublicKey().Bytes()

	entries, err := ParseConfigList(listDER)
	if err != nil {
		return nil, fmt.Errorf("ech pem: %w", err)
	}
	for _, rawCfg := range entries {
		cfg, err := ParseConfig(rawCfg)
		if err != nil {
			return nil, fmt.Errorf("ech pem: %w", err)
		}
		if cfg.KEMID == hpkeKey.KEM().ID() && bytes.Equal(cfg.PublicKey, pubBytes) {
			kemName, err := KEMNameByID(cfg.KEMID)
			if err != nil {
				return nil, err
			}
			return &KeyPair{
				ConfigID:   cfg.ConfigID,
				KEM:        kemName,
				KEMID:      cfg.KEMID,
				PublicName: cfg.PublicName,
				PrivateKey: privBytes,
				Config:     rawCfg,
			}, nil
		}
	}
	return nil, fmt.Errorf("ech pem: private key does not match any ECHConfig in ECHCONFIG block")
}

func marshalPrivateKeyPKCS8(kemName string, rawPriv []byte) ([]byte, error) {
	var curve ecdh.Curve
	switch kemName {
	case "", "x25519":
		curve = ecdh.X25519()
	case "p256":
		curve = ecdh.P256()
	case "p384":
		curve = ecdh.P384()
	default:
		return nil, fmt.Errorf("ech pem: KEM %q cannot be encoded as RFC 9934 PKCS#8 PEM (use json deploy format or a DHKEM curve)", kemName)
	}
	key, err := curve.NewPrivateKey(rawPriv)
	if err != nil {
		return nil, fmt.Errorf("ech pem: decode %s private key: %w", kemName, err)
	}
	return x509.MarshalPKCS8PrivateKey(key)
}
