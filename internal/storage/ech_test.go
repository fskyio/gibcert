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

package storage

import (
	"bytes"
	"errors"
	"os"
	"slices"
	"testing"
	"time"
)

func TestStoreECHMetaAndKeys(t *testing.T) {
	store := New(t.TempDir())
	if err := store.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	meta := ECHMeta{
		Name: "edge",
		Active: &ECHKeyRecord{
			ID:            "k1",
			ConfigID:      42,
			KEM:           "x25519",
			KEMID:         0x0020,
			PublicName:    "public.example.com",
			MaxNameLength: 64,
			CipherSuites:  []string{"hkdf-sha256/aes-128-gcm"},
			CreatedAt:     now,
			PublishedAt:   now,
			ConfigListB64: "AQID",
		},
	}
	if err := store.SaveECHMeta("edge", meta); err != nil {
		t.Fatalf("SaveECHMeta: %v", err)
	}
	loaded, err := store.LoadECHMeta("edge")
	if err != nil {
		t.Fatalf("LoadECHMeta: %v", err)
	}
	if loaded.Active == nil || loaded.Active.ID != "k1" || loaded.Active.ConfigID != 42 {
		t.Fatalf("loaded = %+v", loaded)
	}

	if err := store.WriteECHKeyFiles("edge", "k1", []byte("priv"), []byte("cfg")); err != nil {
		t.Fatalf("WriteECHKeyFiles: %v", err)
	}
	priv, cfg, err := store.ReadECHKeyFiles("edge", "k1")
	if err != nil {
		t.Fatalf("ReadECHKeyFiles: %v", err)
	}
	if !bytes.Equal(priv, []byte("priv")) || !bytes.Equal(cfg, []byte("cfg")) {
		t.Fatalf("read mismatch: %q %q", priv, cfg)
	}

	names, err := store.ListECHNames()
	if err != nil || !slices.Equal(names, []string{"edge"}) {
		t.Fatalf("ListECHNames = %v, %v", names, err)
	}

	if err := store.DeleteECHKeyFiles("edge", "k1"); err != nil {
		t.Fatalf("DeleteECHKeyFiles: %v", err)
	}
	if _, _, err := store.ReadECHKeyFiles("edge", "k1"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ReadECHKeyFiles after delete err = %v, want ErrNotExist", err)
	}

	if err := store.DeleteECH("edge"); err != nil {
		t.Fatalf("DeleteECH: %v", err)
	}
	names, err = store.ListECHNames()
	if err != nil || len(names) != 0 {
		t.Fatalf("ListECHNames after DeleteECH = %v, %v", names, err)
	}
}
