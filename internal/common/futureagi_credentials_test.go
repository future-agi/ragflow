//
//  Copyright 2026 The InfiniFlow Authors. All Rights Reserved.
//
//  Licensed under the Apache License, Version 2.0 (the "License");
//  you may not use this file except in compliance with the License.
//  You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
//  Unless required by applicable law or agreed to in writing, software
//  distributed under the License is distributed on an "AS IS" BASIS,
//  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
//  See the License for the specific language governing permissions and
//  limitations under the License.
//

package common

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

const (
	testFutureAGIKey    = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	testFutureAGIAltKey = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
)

func clearFutureAGIKeyEnvs(t *testing.T) {
	t.Helper()
	t.Setenv(EnvRAGFlowFutureAGIKey, "")
	t.Setenv(EnvRAGFlowConnectorKey, "")
	t.Setenv(EnvRAGFlowSecretKey, "")
}

func TestFutureAGIKeyPrecedenceAndValidation(t *testing.T) {
	clearFutureAGIKeyEnvs(t)

	key, err := FutureAGIKey()
	if err != nil || key != nil {
		t.Fatalf("unset keys: got (%v, %v), want (nil, nil)", key, err)
	}
	if _, err := RequireFutureAGIKey(); !errors.Is(err, ErrFutureAGIKeyNotSet) {
		t.Fatalf("RequireFutureAGIKey without env = %v, want ErrFutureAGIKeyNotSet", err)
	}

	// Lowest precedence: derived from RAGFLOW_SECRET_KEY.
	t.Setenv(EnvRAGFlowSecretKey, "shared-app-secret-value")
	key, err = FutureAGIKey()
	wantDerived := sha256.Sum256([]byte("ragflow:futureagi:v1:shared-app-secret-value"))
	if err != nil || !bytes.Equal(key, wantDerived[:]) {
		t.Fatalf("secret key derivation: got (%x, %v), want (%x, nil)", key, err, wantDerived[:])
	}

	// Middle precedence: RAGFLOW_CONNECTOR_KEY overrides RAGFLOW_SECRET_KEY.
	t.Setenv(EnvRAGFlowConnectorKey, testFutureAGIAltKey)
	key, err = FutureAGIKey()
	wantAlt, _ := base64.StdEncoding.DecodeString(testFutureAGIAltKey)
	if err != nil || !bytes.Equal(key, wantAlt) {
		t.Fatalf("connector key override: got (%x, %v), want (%x, nil)", key, err, wantAlt)
	}

	// Highest precedence: RAGFLOW_FUTUREAGI_KEY overrides both.
	t.Setenv(EnvRAGFlowFutureAGIKey, testFutureAGIKey)
	key, err = FutureAGIKey()
	wantDedicated, _ := base64.StdEncoding.DecodeString(testFutureAGIKey)
	if err != nil || !bytes.Equal(key, wantDedicated) {
		t.Fatalf("dedicated key override: got (%x, %v), want (%x, nil)", key, err, wantDedicated)
	}

	// Malformed dedicated key must fail instead of falling through.
	for _, bad := range []string{"not-base64-!!", base64.StdEncoding.EncodeToString(make([]byte, 16)), testFutureAGIKey + "\n", testFutureAGIKey + "\r\n"} {
		t.Setenv(EnvRAGFlowFutureAGIKey, bad)
		key, err = FutureAGIKey()
		if err == nil || key != nil {
			t.Fatalf("bad key %q: got (%v, %v), want error", bad, key, err)
		}
		if !strings.Contains(err.Error(), EnvRAGFlowFutureAGIKey) || strings.Contains(err.Error(), strings.TrimSpace(bad)) {
			t.Fatalf("bad key %q error %q must name env var without leaking key value", bad, err)
		}
	}
}

func TestFutureAGICredentialsRoundTripAndFailClosed(t *testing.T) {
	clearFutureAGIKeyEnvs(t)

	if got, err := EncryptFutureAGISecret("fi-secret-9999"); !errors.Is(err, ErrFutureAGIKeyNotSet) || got != "" {
		t.Fatalf("encrypt without key: got (%q, %v), want ErrFutureAGIKeyNotSet", got, err)
	}

	t.Setenv(EnvRAGFlowConnectorKey, testFutureAGIKey)
	plain := "fi-secret-9999"
	enc1, err := EncryptFutureAGISecret(plain)
	if err != nil {
		t.Fatalf("encrypt 1: %v", err)
	}
	enc2, err := EncryptFutureAGISecret(plain)
	if err != nil {
		t.Fatalf("encrypt 2: %v", err)
	}
	if !strings.HasPrefix(enc1, FutureAGICredentialsPrefix) || strings.Contains(enc1, plain) || enc1 == plain {
		t.Fatalf("encrypted value = %q, want enc:v1: ciphertext without plaintext", enc1)
	}
	if enc1 == enc2 {
		t.Fatal("encrypting identical plaintext twice must use distinct nonces")
	}
	dec, err := DecryptFutureAGISecret(enc1)
	if err != nil || dec != plain {
		t.Fatalf("decrypt: got (%q, %v), want (%q, nil)", dec, err, plain)
	}

	// Values literally prefixed with enc: submitted by a caller encrypt and round-trip intact.
	encLiteral, err := EncryptFutureAGISecret("enc:v1:literal-user-secret")
	if err != nil {
		t.Fatalf("encrypt literal enc-prefixed key: %v", err)
	}
	if encLiteral == "enc:v1:literal-user-secret" {
		t.Fatal("enc-prefixed user input must still be encrypted")
	}
	decLiteral, err := DecryptFutureAGISecret(encLiteral)
	if err != nil || decLiteral != "enc:v1:literal-user-secret" {
		t.Fatalf("decrypt literal enc-prefixed key: got (%q, %v)", decLiteral, err)
	}

	// Empty and unmigrated legacy plaintext pass through on decrypt cleanly.
	if got, err := DecryptFutureAGISecret(""); err != nil || got != "" {
		t.Fatalf("decrypt empty: got (%q, %v)", got, err)
	}
	if got, err := DecryptFutureAGISecret("legacy-plain"); err != nil || got != "legacy-plain" {
		t.Fatalf("decrypt legacy plain: got (%q, %v)", got, err)
	}
}

func TestDecryptFutureAGICredentialsErrorsDoNotLeakSecrets(t *testing.T) {
	clearFutureAGIKeyEnvs(t)
	t.Setenv(EnvRAGFlowFutureAGIKey, testFutureAGIKey)
	enc, err := EncryptFutureAGISecret("very-sensitive-key-value")
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(enc, FutureAGICredentialsPrefix))
	if err != nil {
		t.Fatal(err)
	}
	sealed[len(sealed)-1] ^= 0x01
	tampered := FutureAGICredentialsPrefix + base64.StdEncoding.EncodeToString(sealed)

	cases := []struct {
		name    string
		key     string
		value   string
		wantErr error
	}{
		{"missing key", "", enc, ErrFutureAGIKeyNotSet},
		{"wrong key", testFutureAGIAltKey, enc, ErrFutureAGIDecrypt},
		{"tampered ciphertext", testFutureAGIKey, tampered, ErrFutureAGIDecrypt},
		{"unknown version", testFutureAGIKey, "enc:v2:abc", ErrFutureAGIDecrypt},
		{"bad base64", testFutureAGIKey, "enc:v1:%%%", ErrFutureAGIDecrypt},
		{"truncated ciphertext", testFutureAGIKey, "enc:v1:" + base64.StdEncoding.EncodeToString([]byte("short")), ErrFutureAGIDecrypt},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(EnvRAGFlowFutureAGIKey, tc.key)
			got, err := DecryptFutureAGISecret(tc.value)
			if !errors.Is(err, tc.wantErr) || got != "" {
				t.Fatalf("got (%q, %v), want (%q, %v)", got, err, "", tc.wantErr)
			}
			msg := err.Error()
			for _, secret := range []string{testFutureAGIKey, testFutureAGIAltKey, "very-sensitive-key-value", strings.TrimPrefix(enc, FutureAGICredentialsPrefix), strings.TrimPrefix(tampered, FutureAGICredentialsPrefix)} {
				if strings.Contains(msg, secret) {
					t.Fatalf("error %q leaked %q", msg, secret)
				}
			}
		})
	}
}

func TestDecryptFutureAGIFixedVector(t *testing.T) {
	clearFutureAGIKeyEnvs(t)
	t.Setenv(EnvRAGFlowConnectorKey, testFutureAGIKey)
	const vector = "enc:v1:ZGVmZ2hpamtsbW5vLnLzABCRM/oTETqLqAAe3SczPo2a1cReuj3I6R9QHw=="
	got, err := DecryptFutureAGISecret(vector)
	if err != nil || got != "fi-fixed-secret" {
		t.Fatalf("fixed vector decrypt = (%q, %v), want (%q, nil)", got, err, "fi-fixed-secret")
	}
}
