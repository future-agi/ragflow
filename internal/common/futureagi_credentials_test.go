// Copyright 2026 The InfiniFlow Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package common

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

const (
	testFutureAGIKey    = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	testFutureAGIAltKey = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
	testFutureAGIK3     = "AgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICE="
	testFutureAGIEP     = "https://api.futureagi.com"
)

func clearFutureAGIKeyEnvs(t *testing.T) {
	t.Helper()
	for _, k := range []string{EnvRAGFlowFutureAGIKey, EnvRAGFlowConnectorKey, EnvRAGFlowSecretKey, EnvRAGFlowFutureAGIKeyPrevious, EnvRAGFlowConnectorKeyPrevious, EnvRAGFlowSecretKeyPrevious} {
		t.Setenv(k, "")
	}
}
func TestFutureAGIKeyPrecedenceAndValidation(t *testing.T) {
	clearFutureAGIKeyEnvs(t)
	if key, err := FutureAGIKey(); err != nil || key != nil {
		t.Fatalf("unset: (%v, %v)", key, err)
	}
	if _, err := RequireFutureAGIKey(); !errors.Is(err, ErrFutureAGIKeyNotSet) {
		t.Fatalf("RequireFutureAGIKey = %v", err)
	}
	t.Setenv(EnvRAGFlowSecretKey, "shared-app-secret-value")
	wantDerived, _ := hkdf.Key(sha256.New, []byte("shared-app-secret-value"), []byte(futureAGISecretSalt), futureAGISecretInfo, connectorCredentialsKeyBytes)
	if key, err := FutureAGIKey(); err != nil || !bytes.Equal(key, wantDerived) {
		t.Fatalf("HKDF: (%x, %v)", key, err)
	}
	t.Setenv(EnvRAGFlowConnectorKey, testFutureAGIAltKey)
	wantAlt, _ := base64.StdEncoding.DecodeString(testFutureAGIAltKey)
	if key, err := FutureAGIKey(); err != nil || !bytes.Equal(key, wantAlt) {
		t.Fatalf("connector: (%x, %v)", key, err)
	}
	t.Setenv(EnvRAGFlowFutureAGIKey, testFutureAGIKey)
	wantDed, _ := base64.StdEncoding.DecodeString(testFutureAGIKey)
	if key, err := FutureAGIKey(); err != nil || !bytes.Equal(key, wantDed) {
		t.Fatalf("dedicated: (%x, %v)", key, err)
	}
	for _, env := range []string{EnvRAGFlowFutureAGIKey, EnvRAGFlowFutureAGIKeyPrevious, EnvRAGFlowConnectorKeyPrevious} {
		for _, bad := range []string{"not-base64-!!", base64.StdEncoding.EncodeToString(make([]byte, 16)), testFutureAGIKey + "\n"} {
			t.Setenv(env, bad)
			if k, err := FutureAGIKey(); err == nil || k != nil || !strings.Contains(err.Error(), env) || strings.Contains(err.Error(), strings.TrimSpace(bad)) {
				t.Fatalf("%s=%q -> (%v, %v)", env, bad, k, err)
			}
			t.Setenv(env, testFutureAGIKey)
		}
	}
}
func TestFutureAGIRoundTripAADAndKeyring(t *testing.T) {
	clearFutureAGIKeyEnvs(t)
	if got, err := EncryptFutureAGISecret("fi-secret", "t1", FutureAGIAPIKeyColumn, testFutureAGIEP); !errors.Is(err, ErrFutureAGIKeyNotSet) || got != "" {
		t.Fatalf("no key: (%q, %v)", got, err)
	}
	t.Setenv(EnvRAGFlowConnectorKey, testFutureAGIKey)
	for _, plain := range []string{"fi-secret-9999", "enc:v1:literal-user-secret"} {
		e1, err := EncryptFutureAGISecret(plain, "t1", FutureAGIAPIKeyColumn, testFutureAGIEP)
		e2, _ := EncryptFutureAGISecret(plain, "t1", FutureAGIAPIKeyColumn, testFutureAGIEP)
		if err != nil || !strings.HasPrefix(e1, FutureAGICredentialsPrefix) || e1 == plain || e1 == e2 {
			t.Fatalf("encrypt %q -> (%q, %v)", plain, e1, err)
		}
		if dec, err := DecryptFutureAGISecret(e1, "t1", FutureAGIAPIKeyColumn, testFutureAGIEP); err != nil || dec != plain {
			t.Fatalf("decrypt: (%q, %v)", dec, err)
		}
	}
	for _, raw := range []string{"", "legacy-plain"} {
		if got, err := DecryptFutureAGISecret(raw, "t1", FutureAGIAPIKeyColumn, testFutureAGIEP); err != nil || got != raw {
			t.Fatalf("pass-through %q: (%q, %v)", raw, got, err)
		}
	}
	enc, _ := EncryptFutureAGISecret("bound", "tenant-a", FutureAGIAPIKeyColumn, testFutureAGIEP)
	for _, m := range []struct{ t, c, e string }{{"tenant-b", FutureAGIAPIKeyColumn, testFutureAGIEP}, {"tenant-a", FutureAGISecretKeyColumn, testFutureAGIEP}, {"tenant-a", FutureAGIAPIKeyColumn, "https://attacker.example"}, {"", FutureAGIAPIKeyColumn, testFutureAGIEP}} {
		if got, err := DecryptFutureAGISecret(enc, m.t, m.c, m.e); !errors.Is(err, ErrFutureAGIDecrypt) || got != "" {
			t.Fatalf("AAD %+v: (%q, %v)", m, got, err)
		}
	}
	clearFutureAGIKeyEnvs(t)
	t.Setenv(EnvRAGFlowSecretKey, "initial-secret-key")
	encS, _ := EncryptFutureAGISecret("s-val", "t1", FutureAGIAPIKeyColumn, testFutureAGIEP)
	t.Setenv(EnvRAGFlowConnectorKey, testFutureAGIAltKey)
	if pt, primary, err := DecryptFutureAGISecretWithStatus(encS, "t1", FutureAGIAPIKeyColumn, testFutureAGIEP); err != nil || pt != "s-val" || primary {
		t.Fatalf("precedence fallback: (%q, %v, %v)", pt, primary, err)
	}
	clearFutureAGIKeyEnvs(t)
	t.Setenv(EnvRAGFlowFutureAGIKey, testFutureAGIKey)
	encK1, _ := EncryptFutureAGISecret("k1-val", "t1", FutureAGISecretKeyColumn, testFutureAGIEP)
	t.Setenv(EnvRAGFlowFutureAGIKey, "")
	t.Setenv(EnvRAGFlowFutureAGIKeyPrevious, testFutureAGIKey)
	if _, err := EncryptFutureAGISecret("x", "t1", FutureAGIAPIKeyColumn, testFutureAGIEP); !errors.Is(err, ErrFutureAGIKeyNotSet) {
		t.Fatalf("_PREVIOUS encrypt = %v", err)
	}
	t.Setenv(EnvRAGFlowFutureAGIKey, testFutureAGIK3)
	if pt, primary, err := DecryptFutureAGISecretWithStatus(encK1, "t1", FutureAGISecretKeyColumn, testFutureAGIEP); err != nil || pt != "k1-val" || primary {
		t.Fatalf("_PREVIOUS decrypt: (%q, %v, %v)", pt, primary, err)
	}
	raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(encK1, FutureAGICredentialsPrefix))
	raw[len(raw)-1] ^= 0x01
	tampered := FutureAGICredentialsPrefix + base64.StdEncoding.EncodeToString(raw)
	for _, tc := range []struct {
		k, v string
		want error
	}{{"", encK1, ErrFutureAGIKeyNotSet}, {testFutureAGIAltKey, encK1, ErrFutureAGIDecrypt}, {testFutureAGIKey, tampered, ErrFutureAGIDecrypt}, {testFutureAGIKey, "enc:v2:abc", ErrFutureAGIDecrypt}, {testFutureAGIKey, "enc:v1:%%%", ErrFutureAGIDecrypt}, {testFutureAGIKey, "enc:v1:c2hvcnQ=", ErrFutureAGIDecrypt}} {
		t.Setenv(EnvRAGFlowFutureAGIKeyPrevious, "")
		t.Setenv(EnvRAGFlowFutureAGIKey, tc.k)
		if got, err := DecryptFutureAGISecret(tc.v, "t1", FutureAGISecretKeyColumn, testFutureAGIEP); !errors.Is(err, tc.want) || got != "" {
			t.Fatalf("%+v -> (%q, %v)", tc, got, err)
		}
	}
}
