// Copyright 2026 The InfiniFlow Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package common

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
)

const (
	FutureAGICredentialsPrefix = "enc:v1:"
	FutureAGIAPIKeyColumn      = "api_key"
	FutureAGISecretKeyColumn   = "secret_key"
	futureAGISecretSalt        = "ragflow:futureagi:salt:v1"
	futureAGISecretInfo        = "ragflow:futureagi:v1"
)

// Errors never include keys, ciphertexts, or plaintext credentials.
var (
	ErrFutureAGIKeyNotSet = errors.New("Future AGI encryption key is not set; set " + EnvRAGFlowFutureAGIKey + ", " + EnvRAGFlowConnectorKey + ", or " + EnvRAGFlowSecretKey)
	ErrFutureAGIDecrypt   = errors.New("cannot decrypt Future AGI credentials: wrong encryption key or corrupted value")
)

type futureAGIKeyring struct {
	primary     []byte
	decryptKeys [][]byte
}

func deriveFutureAGISecretEnvKey(envName string) ([]byte, error) {
	secret := GetEnv(envName)
	if secret == "" {
		return nil, nil
	}
	if strings.ContainsAny(secret, "\r\n") {
		return nil, fmt.Errorf("%s contains invalid line break characters", envName)
	}
	return hkdf.Key(sha256.New, []byte(secret), []byte(futureAGISecretSalt), futureAGISecretInfo, connectorCredentialsKeyBytes)
}
func loadFutureAGIKeyring() (*futureAGIKeyring, error) {
	specs := []struct {
		env             string
		secret, primary bool
	}{
		{EnvRAGFlowFutureAGIKey, false, true}, {EnvRAGFlowConnectorKey, false, true}, {EnvRAGFlowSecretKey, true, true},
		{EnvRAGFlowFutureAGIKeyPrevious, false, false}, {EnvRAGFlowConnectorKeyPrevious, false, false}, {EnvRAGFlowSecretKeyPrevious, true, false},
	}
	kr := &futureAGIKeyring{}
	for _, s := range specs {
		fn := decodeAES256Base64EnvKey
		if s.secret {
			fn = deriveFutureAGISecretEnvKey
		}
		key, err := fn(s.env)
		if err != nil {
			return nil, err
		}
		if key == nil {
			continue
		}
		if s.primary && kr.primary == nil {
			kr.primary = key
		}
		if !slices.ContainsFunc(kr.decryptKeys, func(k []byte) bool { return bytes.Equal(k, key) }) {
			kr.decryptKeys = append(kr.decryptKeys, key)
		}
	}
	return kr, nil
}

// ValidateFutureAGIKey validates all configured Future AGI key env vars at startup.
func ValidateFutureAGIKey() error { _, err := loadFutureAGIKeyring(); return err }

// FutureAGIKey resolves the primary 32-byte key (RAGFLOW_FUTUREAGI_KEY > RAGFLOW_CONNECTOR_KEY > HKDF(RAGFLOW_SECRET_KEY)).
func FutureAGIKey() ([]byte, error) {
	kr, err := loadFutureAGIKeyring()
	if err != nil {
		return nil, err
	}
	return kr.primary, nil
}

// RequireFutureAGIKey returns the primary encryption key or ErrFutureAGIKeyNotSet.
func RequireFutureAGIKey() ([]byte, error) {
	if key, err := FutureAGIKey(); err != nil || key != nil {
		return key, err
	}
	return nil, ErrFutureAGIKeyNotSet
}

// FutureAGISecretAAD builds deterministic AAD binding ciphertext to tenant, column, and endpoint.
func FutureAGISecretAAD(tenantID, column, endpoint string) []byte {
	return []byte(fmt.Sprintf("ragflow:futureagi:v1:%d:%s:%d:%s:%d:%s", len(tenantID), tenantID, len(column), column, len(endpoint), endpoint))
}

// EncryptFutureAGISecret seals a non-empty secret with AES-256-GCM bound to tenant/column/endpoint AAD.
func EncryptFutureAGISecret(plaintext, tenantID, column, endpoint string) (string, error) {
	key, err := RequireFutureAGIKey()
	if err != nil || plaintext == "" {
		return "", err
	}
	if tenantID == "" || column == "" {
		return "", errors.New("tenant_id and column are required to encrypt Future AGI credentials")
	}
	return sealAESGCMValue(key, []byte(plaintext), FutureAGISecretAAD(tenantID, column, endpoint), FutureAGICredentialsPrefix)
}

// DecryptFutureAGISecretWithStatus tries all configured keyring candidates and reports whether primary succeeded.
func DecryptFutureAGISecretWithStatus(stored, tenantID, column, endpoint string) (string, bool, error) {
	if stored == "" || !strings.HasPrefix(stored, "enc:") {
		return stored, true, nil
	}
	if !strings.HasPrefix(stored, FutureAGICredentialsPrefix) {
		return "", false, ErrFutureAGIDecrypt
	}
	kr, err := loadFutureAGIKeyring()
	if err != nil {
		return "", false, err
	}
	if len(kr.decryptKeys) == 0 {
		return "", false, ErrFutureAGIKeyNotSet
	}
	if tenantID == "" || column == "" {
		return "", false, ErrFutureAGIDecrypt
	}
	aad := FutureAGISecretAAD(tenantID, column, endpoint)
	for i, key := range kr.decryptKeys {
		if pt, err := openAESGCMValue(key, stored, aad, FutureAGICredentialsPrefix, ErrFutureAGIDecrypt); err == nil {
			return string(pt), kr.primary != nil && i == 0, nil
		}
	}
	return "", false, ErrFutureAGIDecrypt
}

// DecryptFutureAGISecret decodes an encrypted secret bound to its tenant, column, and endpoint.
func DecryptFutureAGISecret(stored, tenantID, column, endpoint string) (string, error) {
	pt, _, err := DecryptFutureAGISecretWithStatus(stored, tenantID, column, endpoint)
	return pt, err
}

// HasEncryptedFutureAGISecret reports whether stored carries an "enc:" prefix.
func HasEncryptedFutureAGISecret(stored string) bool { return strings.HasPrefix(stored, "enc:") }
