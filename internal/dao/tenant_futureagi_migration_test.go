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

package dao

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"gorm.io/gorm"

	"ragflow/internal/common"
)

func insertRawFutureAGI(t *testing.T, db *gorm.DB, tenantID, apiKey, secretKey string) {
	t.Helper()
	if err := db.Exec(
		"INSERT INTO tenant_futureagi (tenant_id, api_key, secret_key, endpoint, project_name, redact) VALUES (?, ?, ?, ?, ?, ?)",
		tenantID, apiKey, secretKey, "https://api.futureagi.com", "proj", false,
	).Error; err != nil {
		t.Fatalf("insert raw tenant_futureagi %q: %v", tenantID, err)
	}
}

func TestMigrateFutureAGICredentialsEncryptsPlaintextAndIsIdempotent(t *testing.T) {
	t.Setenv(common.EnvRAGFlowFutureAGIKey, "")
	t.Setenv(common.EnvRAGFlowConnectorKey, testConnectorKey)
	t.Setenv(common.EnvRAGFlowSecretKey, "")
	db := setupFutureAGIDAOTestDB(t)
	ctx := context.Background()

	insertRawFutureAGI(t, db, "tenant-plain", "plain-api-1", "plain-secret-1")
	preEncryptedAPI, err := common.EncryptFutureAGISecret("already-api")
	if err != nil {
		t.Fatal(err)
	}
	preEncryptedSecret, err := common.EncryptFutureAGISecret("already-secret")
	if err != nil {
		t.Fatal(err)
	}
	insertRawFutureAGI(t, db, "tenant-enc", preEncryptedAPI, preEncryptedSecret)

	if err := migrateFutureAGICredentials(ctx, db); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	rawAPI, rawSecret := rawFutureAGIColumns(t, db, "tenant-plain")
	if !strings.HasPrefix(rawAPI, common.FutureAGICredentialsPrefix) || rawAPI == "plain-api-1" || strings.Contains(rawAPI, "plain-api-1") {
		t.Fatalf("migrated api_key = %q, want encrypted enc:v1: column", rawAPI)
	}
	if !strings.HasPrefix(rawSecret, common.FutureAGICredentialsPrefix) || rawSecret == "plain-secret-1" || strings.Contains(rawSecret, "plain-secret-1") {
		t.Fatalf("migrated secret_key = %q, want encrypted enc:v1: column", rawSecret)
	}

	decRow, err := NewFutureAGI().GetByTenantID(ctx, db, "tenant-plain")
	if err != nil || decRow == nil || decRow.APIKey != "plain-api-1" || decRow.SecretKey != "plain-secret-1" {
		t.Fatalf("decrypted row = (%+v, %v)", decRow, err)
	}

	// Already encrypted rows remain byte-for-byte untouched.
	untouchedAPI, untouchedSecret := rawFutureAGIColumns(t, db, "tenant-enc")
	if untouchedAPI != preEncryptedAPI || untouchedSecret != preEncryptedSecret {
		t.Fatalf("pre-encrypted row changed: (%q, %q) != (%q, %q)", untouchedAPI, untouchedSecret, preEncryptedAPI, preEncryptedSecret)
	}

	// A second migration pass is a no-op.
	if err := migrateFutureAGICredentials(ctx, db); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
	againAPI, againSecret := rawFutureAGIColumns(t, db, "tenant-plain")
	if againAPI != rawAPI || againSecret != rawSecret {
		t.Fatalf("second run rewrote encrypted row: (%q, %q) != (%q, %q)", againAPI, againSecret, rawAPI, rawSecret)
	}
}

func TestMigrateFutureAGICredentialsCoversMultipleBatches(t *testing.T) {
	t.Setenv(common.EnvRAGFlowFutureAGIKey, testConnectorKey)
	t.Setenv(common.EnvRAGFlowConnectorKey, "")
	t.Setenv(common.EnvRAGFlowSecretKey, "")
	db := setupFutureAGIDAOTestDB(t)

	total := futureAGICredentialsMigrationBatchSize + 3
	for i := 0; i < total; i++ {
		insertRawFutureAGI(t, db, fmt.Sprintf("tenant-%04d", i), fmt.Sprintf("api-%04d", i), fmt.Sprintf("sec-%04d", i))
	}

	if err := migrateFutureAGICredentials(context.Background(), db); err != nil {
		t.Fatalf("migrate batches: %v", err)
	}

	var encrypted int64
	if err := db.Table("tenant_futureagi").
		Where("api_key LIKE ? AND secret_key LIKE ?", common.FutureAGICredentialsPrefix+"%", common.FutureAGICredentialsPrefix+"%").
		Count(&encrypted).Error; err != nil {
		t.Fatal(err)
	}
	if encrypted != int64(total) {
		t.Fatalf("encrypted rows = %d, want %d", encrypted, total)
	}
}

func TestMigrateFutureAGICredentialsWithoutKeyHandling(t *testing.T) {
	t.Setenv(common.EnvRAGFlowFutureAGIKey, "")
	t.Setenv(common.EnvRAGFlowConnectorKey, "")
	t.Setenv(common.EnvRAGFlowSecretKey, "")
	ctx := context.Background()

	// Missing table succeeds cleanly without a key.
	noTableDB := setupSyncTaskTestDB(t)
	if err := migrateFutureAGICredentials(ctx, noTableDB); err != nil {
		t.Fatalf("missing table without key: %v", err)
	}

	// Empty table succeeds cleanly without a key.
	db := setupFutureAGIDAOTestDB(t)
	if err := migrateFutureAGICredentials(ctx, db); err != nil {
		t.Fatalf("empty table without key: %v", err)
	}

	// Already-encrypted rows succeed without a key because nothing needs encrypting.
	insertRawFutureAGI(t, db, "tenant-enc", "enc:v1:opaque", "enc:v1:opaque2")
	if err := migrateFutureAGICredentials(ctx, db); err != nil {
		t.Fatalf("encrypted-only table without key: %v", err)
	}

	// Plaintext rows fail closed without corrupting data when no key is set.
	insertRawFutureAGI(t, db, "tenant-plain", "plain-api", "plain-sec")
	err := migrateFutureAGICredentials(ctx, db)
	if !errors.Is(err, common.ErrFutureAGIKeyNotSet) {
		t.Fatalf("plaintext migration without key = %v, want ErrFutureAGIKeyNotSet", err)
	}
	gotAPI, gotSecret := rawFutureAGIColumns(t, db, "tenant-plain")
	if gotAPI != "plain-api" || gotSecret != "plain-sec" {
		t.Fatalf("failed migration altered row: (%q, %q)", gotAPI, gotSecret)
	}
}
