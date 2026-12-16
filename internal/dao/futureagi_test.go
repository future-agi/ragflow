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
	"strings"
	"testing"

	"gorm.io/gorm"

	"ragflow/internal/common"
	"ragflow/internal/entity"
)

func setupFutureAGIDAOTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db := setupSyncTaskTestDB(t)
	if err := db.AutoMigrate(&entity.TenantFutureAGI{}); err != nil {
		t.Fatalf("migrate TenantFutureAGI: %v", err)
	}
	return db
}

func rawFutureAGIColumns(t *testing.T, db *gorm.DB, tenantID string) (string, string) {
	t.Helper()
	var raw struct {
		APIKey    string `gorm:"column:api_key"`
		SecretKey string `gorm:"column:secret_key"`
	}
	if err := db.Raw("SELECT api_key, secret_key FROM tenant_futureagi WHERE tenant_id = ?", tenantID).Scan(&raw).Error; err != nil {
		t.Fatalf("read raw tenant_futureagi: %v", err)
	}
	return raw.APIKey, raw.SecretKey
}

func TestFutureAGIDAOEncryptsAtRestAndDecryptsOnRead(t *testing.T) {
	t.Setenv(common.EnvRAGFlowFutureAGIKey, testConnectorKey)
	t.Setenv(common.EnvRAGFlowConnectorKey, "")
	t.Setenv(common.EnvRAGFlowSecretKey, "")
	db := setupFutureAGIDAOTestDB(t)
	ctx := context.Background()
	d := NewFutureAGI()

	input := &entity.TenantFutureAGI{
		TenantID:    "tenant-1",
		APIKey:      "fi-api-key-1234",
		SecretKey:   "fi-secret-key-5678",
		Endpoint:    "https://api.futureagi.com",
		ProjectName: "proj",
		Redact:      true,
	}
	if err := d.SaveByTenantID(ctx, db, input); err != nil {
		t.Fatalf("SaveByTenantID: %v", err)
	}
	if input.APIKey != "fi-api-key-1234" || input.SecretKey != "fi-secret-key-5678" {
		t.Fatalf("SaveByTenantID mutated caller struct: %+v", input)
	}

	rawAPI, rawSecret := rawFutureAGIColumns(t, db, "tenant-1")
	if !strings.HasPrefix(rawAPI, common.FutureAGICredentialsPrefix) || rawAPI == input.APIKey || strings.Contains(rawAPI, input.APIKey) {
		t.Fatalf("raw api_key = %q, want encrypted column without plaintext", rawAPI)
	}
	if !strings.HasPrefix(rawSecret, common.FutureAGICredentialsPrefix) || rawSecret == input.SecretKey || strings.Contains(rawSecret, input.SecretKey) {
		t.Fatalf("raw secret_key = %q, want encrypted column without plaintext", rawSecret)
	}

	got, err := d.GetByTenantID(ctx, db, "tenant-1")
	if err != nil {
		t.Fatalf("GetByTenantID: %v", err)
	}
	if got == nil || got.APIKey != input.APIKey || got.SecretKey != input.SecretKey || !got.Redact {
		t.Fatalf("decrypted row = %+v, want matching credentials", got)
	}

	// Updating re-encrypts both keys cleanly on conflict.
	updated := &entity.TenantFutureAGI{
		TenantID:    "tenant-1",
		APIKey:      "fi-api-rotated",
		SecretKey:   "fi-secret-rotated",
		Endpoint:    "https://collector.example.com",
		ProjectName: "proj-2",
		Redact:      false,
	}
	if err := d.SaveByTenantID(ctx, db, updated); err != nil {
		t.Fatalf("SaveByTenantID update: %v", err)
	}
	rawAPI2, rawSecret2 := rawFutureAGIColumns(t, db, "tenant-1")
	if rawAPI2 == rawAPI || rawSecret2 == rawSecret || strings.Contains(rawAPI2, "fi-api-rotated") || strings.Contains(rawSecret2, "fi-secret-rotated") {
		t.Fatalf("updated raw columns leaked or failed to rotate: %q / %q", rawAPI2, rawSecret2)
	}
	got, err = d.GetByTenantID(ctx, db, "tenant-1")
	if err != nil || got.APIKey != "fi-api-rotated" || got.SecretKey != "fi-secret-rotated" || got.ProjectName != "proj-2" {
		t.Fatalf("updated decrypted row = (%+v, %v)", got, err)
	}

	// Missing or wrong key fails cleanly on read, and delete still works without the key.
	t.Setenv(common.EnvRAGFlowFutureAGIKey, "")
	if _, err := d.GetByTenantID(ctx, db, "tenant-1"); !errors.Is(err, common.ErrFutureAGIKeyNotSet) {
		t.Fatalf("read without key = %v, want ErrFutureAGIKeyNotSet", err)
	}
	if err := d.DeleteByTenantID(ctx, db, "tenant-1"); err != nil {
		t.Fatalf("DeleteByTenantID without key: %v", err)
	}
}

func TestFutureAGIDAORejectsSaveWithoutEncryptionKey(t *testing.T) {
	t.Setenv(common.EnvRAGFlowFutureAGIKey, "")
	t.Setenv(common.EnvRAGFlowConnectorKey, "")
	t.Setenv(common.EnvRAGFlowSecretKey, "")
	db := setupFutureAGIDAOTestDB(t)

	err := NewFutureAGI().SaveByTenantID(context.Background(), db, &entity.TenantFutureAGI{
		TenantID:    "tenant-1",
		APIKey:      "fi-api-key",
		SecretKey:   "fi-secret-key",
		Endpoint:    "https://api.futureagi.com",
		ProjectName: "proj",
	})
	if !errors.Is(err, common.ErrFutureAGIKeyNotSet) {
		t.Fatalf("SaveByTenantID without key = %v, want ErrFutureAGIKeyNotSet", err)
	}
	var count int64
	if err := db.Model(&entity.TenantFutureAGI{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("row count = %d (err=%v), want 0", count, err)
	}
}
