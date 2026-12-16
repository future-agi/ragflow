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
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
)

// FutureAGICredentialsPrefix versions the at-rest AES-256-GCM ciphertext format
// for stored tenant_futureagi secrets.
const FutureAGICredentialsPrefix = "enc:v1:"

// Errors never include the encryption key, ciphertext, or plaintext credential values.
var (
	ErrFutureAGIKeyNotSet = errors.New("Future AGI encryption key is not set; set " + EnvRAGFlowFutureAGIKey + " or " + EnvRAGFlowConnectorKey)
	ErrFutureAGIDecrypt   = errors.New("cannot decrypt Future AGI credentials: wrong encryption key or corrupted value")
)

// ValidateFutureAGIKey validates explicit Future AGI key configuration at startup
// when set, without requiring Future AGI tracing to be configured.
func ValidateFutureAGIKey() error {
	if _, err := decodeAES256Base64EnvKey(EnvRAGFlowFutureAGIKey); err != nil {
		return err
	}
	if secret := GetEnv(EnvRAGFlowSecretKey); strings.ContainsAny(secret, "\r\n") {
		return fmt.Errorf("%s contains invalid line break characters", EnvRAGFlowSecretKey)
	}
	return nil
}

// FutureAGIKey resolves the 32-byte AES-256 key used for tenant_futureagi credentials
// in precedence order: RAGFLOW_FUTUREAGI_KEY, RAGFLOW_CONNECTOR_KEY, then a
// domain-separated SHA-256 digest of RAGFLOW_SECRET_KEY. Returns (nil, nil) if none is set.
func FutureAGIKey() ([]byte, error) {
	if key, err := decodeAES256Base64EnvKey(EnvRAGFlowFutureAGIKey); err != nil || key != nil {
		return key, err
	}
	if key, err := ConnectorKey(); err != nil || key != nil {
		return key, err
	}
	if secret := GetEnv(EnvRAGFlowSecretKey); secret != "" {
		if strings.ContainsAny(secret, "\r\n") {
			return nil, fmt.Errorf("%s contains invalid line break characters", EnvRAGFlowSecretKey)
		}
		derived := sha256.Sum256([]byte("ragflow:futureagi:v1:" + secret))
		return derived[:], nil
	}
	return nil, nil
}

// RequireFutureAGIKey resolves the encryption key and fails closed when none is configured.
func RequireFutureAGIKey() ([]byte, error) {
	key, err := FutureAGIKey()
	if err != nil {
		return nil, err
	}
	if key == nil {
		return nil, ErrFutureAGIKeyNotSet
	}
	return key, nil
}

// EncryptFutureAGISecret seals a non-empty Future AGI secret with AES-256-GCM.
// It fails closed without an encryption key so plaintext secrets are never persisted.
func EncryptFutureAGISecret(plaintext string) (string, error) {
	key, err := RequireFutureAGIKey()
	if err != nil {
		return "", err
	}
	if plaintext == "" {
		return "", nil
	}
	return sealAESGCMValue(key, []byte(plaintext), FutureAGICredentialsPrefix)
}

// DecryptFutureAGISecret decodes an encrypted Future AGI secret. Legacy rows
// without an "enc:" prefix are returned as-is until migrated.
func DecryptFutureAGISecret(stored string) (string, error) {
	if stored == "" || !strings.HasPrefix(stored, "enc:") {
		return stored, nil
	}
	if !strings.HasPrefix(stored, FutureAGICredentialsPrefix) {
		return "", ErrFutureAGIDecrypt
	}
	key, err := RequireFutureAGIKey()
	if err != nil {
		return "", err
	}
	plaintext, err := openAESGCMValue(key, stored, FutureAGICredentialsPrefix, ErrFutureAGIDecrypt)
	if err != nil {
		return "", err
	}
	return string(plaintext), nil
}

// HasEncryptedFutureAGISecret reports whether stored uses the encrypted "enc:" representation.
func HasEncryptedFutureAGISecret(stored string) bool {
	return strings.HasPrefix(stored, "enc:")
}
