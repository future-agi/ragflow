// Copyright 2026 The InfiniFlow Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package dao

import (
	"context"
	"errors"
	"fmt"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"gorm.io/gorm"
	"ragflow/internal/common"
	"ragflow/internal/entity"
	"strings"
	"testing"
)

func insertRawFutureAGI(t *testing.T, db *gorm.DB, tenantID, apiKey, secretKey string) {
	t.Helper()
	if err := db.Exec("INSERT INTO tenant_futureagi (tenant_id, api_key, secret_key, endpoint, project_name, redact) VALUES (?, ?, ?, ?, ?, ?)",
		tenantID, apiKey, secretKey, "https://api.futureagi.com", "proj", false).Error; err != nil {
		t.Fatal(err)
	}
}
func TestMigrateFutureAGICredentialsBatchesAndIdempotency(t *testing.T) {
	clearFutureAGIDAOKeyEnvs(t)
	t.Setenv(common.EnvRAGFlowConnectorKey, testConnectorKey)
	db, ctx := setupFutureAGIDAOTestDB(t), context.Background()
	preA, _ := common.EncryptFutureAGISecret("already-api", "tenant-enc", common.FutureAGIAPIKeyColumn, "https://api.futureagi.com")
	preS, _ := common.EncryptFutureAGISecret("already-sec", "tenant-enc", common.FutureAGISecretKeyColumn, "https://api.futureagi.com")
	insertRawFutureAGI(t, db, "tenant-enc", preA, preS)
	for i := 0; i < futureAGICredentialsMigrationBatchSize+3; i++ {
		insertRawFutureAGI(t, db, fmt.Sprintf("tenant-%04d", i), fmt.Sprintf("api-%04d", i), fmt.Sprintf("sec-%04d", i))
	}
	if err := migrateFutureAGICredentials(ctx, db); err != nil {
		t.Fatal(err)
	}
	rawA, rawS := assertFutureAGIRawEncrypted(t, db, "tenant-0000", "api-0000", "sec-0000")
	if dec, err := NewFutureAGI().GetByTenantID(ctx, db, "tenant-0000"); err != nil || dec.APIKey != "api-0000" {
		t.Fatalf("decrypted = (%+v, %v)", dec, err)
	}
	if gA, gS := rawFutureAGIColumns(t, db, "tenant-enc"); gA != preA || gS != preS {
		t.Fatal("pre-encrypted row changed")
	}
	if err := migrateFutureAGICredentials(ctx, db); err != nil {
		t.Fatal(err)
	}
	if aA, aS := rawFutureAGIColumns(t, db, "tenant-0000"); aA != rawA || aS != rawS {
		t.Fatal("second migrate rewrote row")
	}
}
func TestMigrateFutureAGICredentialsNoKeyUpgradeSafetyAndRotation(t *testing.T) {
	clearFutureAGIDAOKeyEnvs(t)
	ctx := context.Background()
	core, logs := observer.New(zap.WarnLevel)
	orig := common.Logger
	common.Logger = zap.New(core)
	t.Cleanup(func() { common.Logger = orig })
	if err := migrateFutureAGICredentials(ctx, setupSyncTaskTestDB(t)); err != nil {
		t.Fatal(err)
	}
	db, d := setupFutureAGIDAOTestDB(t), NewFutureAGI()
	insertRawFutureAGI(t, db, "tenant-enc", "enc:v1:opaque", "enc:v1:opaque2")
	if err := migrateFutureAGICredentials(ctx, db); err != nil || logs.Len() != 0 {
		t.Fatalf("encrypted-only without key: err=%v logs=%d", err, logs.Len())
	}
	insertRawFutureAGI(t, db, "tenant-plain", "plain-api", "plain-sec")
	if err := migrateFutureAGICredentials(ctx, db); err != nil {
		t.Fatalf("plaintext migration without key = %v, want nil", err)
	}
	if gA, gS := rawFutureAGIColumns(t, db, "tenant-plain"); gA != "plain-api" || gS != "plain-sec" {
		t.Fatalf("altered plaintext row: (%q, %q)", gA, gS)
	}
	if logs.Len() != 1 || !strings.Contains(logs.All()[0].Message, common.EnvRAGFlowFutureAGIKey) {
		t.Fatalf("warnings = %v", logs.All())
	}
	if row, err := d.GetByTenantID(ctx, db, "tenant-plain"); err != nil || row.APIKey != "plain-api" {
		t.Fatalf("plaintext read = (%+v, %v)", row, err)
	}
	if err := d.SaveByTenantID(ctx, db, &entity.TenantFutureAGI{TenantID: "t-new", APIKey: "a", SecretKey: "b", Endpoint: "https://api.futureagi.com", ProjectName: "p"}); !errors.Is(err, common.ErrFutureAGIKeyNotSet) {
		t.Fatalf("save without key = %v", err)
	}
	t.Setenv(common.EnvRAGFlowSecretKey, "initial-secret-value")
	_ = d.SaveByTenantID(ctx, db, &entity.TenantFutureAGI{TenantID: "t-prec", APIKey: "api-p", SecretKey: "sec-p", Endpoint: "https://api.futureagi.com", ProjectName: "p"})
	oldA, oldS := rawFutureAGIColumns(t, db, "t-prec")
	t.Setenv(common.EnvRAGFlowConnectorKey, testConnectorKey)
	if err := migrateFutureAGICredentials(ctx, db); err != nil {
		t.Fatal(err)
	}
	if newA, newS := rawFutureAGIColumns(t, db, "t-prec"); newA == oldA || newS == oldS {
		t.Fatal("expected re-seal under new primary key")
	}
	t.Setenv(common.EnvRAGFlowSecretKey, "")
	if got, err := d.GetByTenantID(ctx, db, "t-prec"); err != nil || got.APIKey != "api-p" {
		t.Fatalf("read after retiring secret key = (%+v, %v)", got, err)
	}
	clearFutureAGIDAOKeyEnvs(t)
	t.Setenv(common.EnvRAGFlowFutureAGIKey, testConnectorKey)
	_ = d.SaveByTenantID(ctx, db, &entity.TenantFutureAGI{TenantID: "t-rot", APIKey: "api-r", SecretKey: "sec-r", Endpoint: "https://api.futureagi.com", ProjectName: "p"})
	t.Setenv(common.EnvRAGFlowFutureAGIKeyPrevious, testConnectorKey)
	t.Setenv(common.EnvRAGFlowFutureAGIKey, testFutureAGISecondKey)
	insertRawFutureAGI(t, db, "t-bad", "enc:v1:invalid", "enc:v1:invalid")
	if err := migrateFutureAGICredentials(ctx, db); err != nil {
		t.Fatal(err)
	}
	t.Setenv(common.EnvRAGFlowFutureAGIKeyPrevious, "")
	if got, err := d.GetByTenantID(ctx, db, "t-rot"); err != nil || got.APIKey != "api-r" {
		t.Fatalf("read after retiring _PREVIOUS = (%+v, %v)", got, err)
	}
	rotA, rotS := rawFutureAGIColumns(t, db, "t-rot")
	if err := migrateFutureAGICredentials(ctx, db); err != nil {
		t.Fatal(err)
	}
	if aA, aS := rawFutureAGIColumns(t, db, "t-rot"); aA != rotA || aS != rotS {
		t.Fatal("re-running migration rewrote primary-sealed row")
	}
}
