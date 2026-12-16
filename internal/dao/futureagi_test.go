// Copyright 2026 The InfiniFlow Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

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

const testFutureAGISecondKey = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="

func clearFutureAGIDAOKeyEnvs(t *testing.T) {
	t.Helper()
	for _, k := range []string{common.EnvRAGFlowFutureAGIKey, common.EnvRAGFlowConnectorKey, common.EnvRAGFlowSecretKey, common.EnvRAGFlowFutureAGIKeyPrevious, common.EnvRAGFlowConnectorKeyPrevious, common.EnvRAGFlowSecretKeyPrevious} {
		t.Setenv(k, "")
	}
}
func setupFutureAGIDAOTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db := setupSyncTaskTestDB(t)
	if err := db.AutoMigrate(&entity.TenantFutureAGI{}); err != nil {
		t.Fatal(err)
	}
	return db
}
func rawFutureAGIColumns(t *testing.T, db *gorm.DB, tenantID string) (string, string) {
	t.Helper()
	var raw struct{ APIKey, SecretKey string }
	if err := db.Raw("SELECT api_key, secret_key FROM tenant_futureagi WHERE tenant_id = ?", tenantID).Scan(&raw).Error; err != nil {
		t.Fatal(err)
	}
	return raw.APIKey, raw.SecretKey
}
func assertFutureAGIRawEncrypted(t *testing.T, db *gorm.DB, tenantID, plainAPI, plainSecret string) (string, string) {
	t.Helper()
	a, s := rawFutureAGIColumns(t, db, tenantID)
	if !strings.HasPrefix(a, common.FutureAGICredentialsPrefix) || strings.Contains(a, plainAPI) || !strings.HasPrefix(s, common.FutureAGICredentialsPrefix) || strings.Contains(s, plainSecret) {
		t.Fatalf("raw columns leaked or unencrypted: %q / %q", a, s)
	}
	return a, s
}
func TestFutureAGIDAOEncryptsDecryptsAndFailsClosed(t *testing.T) {
	clearFutureAGIDAOKeyEnvs(t)
	db, ctx, d := setupFutureAGIDAOTestDB(t), context.Background(), NewFutureAGI()
	row := &entity.TenantFutureAGI{TenantID: "t1", APIKey: "fi-api-1", SecretKey: "fi-sec-1", Endpoint: "https://api.futureagi.com", ProjectName: "proj", Redact: true}
	if err := d.SaveByTenantID(ctx, db, row); !errors.Is(err, common.ErrFutureAGIKeyNotSet) {
		t.Fatalf("save without key = %v", err)
	}
	t.Setenv(common.EnvRAGFlowFutureAGIKey, testConnectorKey)
	if err := d.SaveByTenantID(ctx, db, row); err != nil || row.APIKey != "fi-api-1" {
		t.Fatalf("save: %v", err)
	}
	r1, r2 := assertFutureAGIRawEncrypted(t, db, "t1", "fi-api-1", "fi-sec-1")
	if got, err := d.GetByTenantID(ctx, db, "t1"); err != nil || got.APIKey != "fi-api-1" || got.SecretKey != "fi-sec-1" || !got.Redact {
		t.Fatalf("GetByTenantID = (%+v, %v)", got, err)
	}
	row.APIKey, row.SecretKey, row.ProjectName = "fi-api-2", "fi-sec-2", "proj-2"
	_ = d.SaveByTenantID(ctx, db, row)
	if u1, u2 := assertFutureAGIRawEncrypted(t, db, "t1", "fi-api-2", "fi-sec-2"); u1 == r1 || u2 == r2 {
		t.Fatal("ciphertext failed to rotate")
	}
	t.Setenv(common.EnvRAGFlowFutureAGIKey, "")
	if _, err := d.GetByTenantID(ctx, db, "t1"); !errors.Is(err, common.ErrFutureAGIKeyNotSet) {
		t.Fatalf("read without key = %v", err)
	}
	if err := d.DeleteByTenantID(ctx, db, "t1"); err != nil {
		t.Fatal(err)
	}
}
func TestFutureAGIDAOSwapAADAndMultiKeyRead(t *testing.T) {
	clearFutureAGIDAOKeyEnvs(t)
	t.Setenv(common.EnvRAGFlowFutureAGIKey, testConnectorKey)
	db, ctx, d := setupFutureAGIDAOTestDB(t), context.Background(), NewFutureAGI()
	for _, id := range []string{"tenant-a", "tenant-b"} {
		_ = d.SaveByTenantID(ctx, db, &entity.TenantFutureAGI{TenantID: id, APIKey: id + "-api", SecretKey: id + "-sec", Endpoint: "https://api.futureagi.com", ProjectName: "p"})
	}
	apiA, secA := rawFutureAGIColumns(t, db, "tenant-a")
	for _, tc := range []struct{ name, sql, a1, a2, target string }{
		{"cross-tenant", "UPDATE tenant_futureagi SET api_key = ?, secret_key = ? WHERE tenant_id = ?", apiA, secA, "tenant-b"},
		{"cross-column", "UPDATE tenant_futureagi SET api_key = ?, secret_key = ? WHERE tenant_id = ?", secA, apiA, "tenant-a"},
		{"tampered-endpoint", "UPDATE tenant_futureagi SET api_key = ?, endpoint = ? WHERE tenant_id = ?", apiA, "https://attacker.example", "tenant-a"},
	} {
		_ = db.Exec(tc.sql, tc.a1, tc.a2, tc.target).Error
		if _, err := d.GetByTenantID(ctx, db, tc.target); !errors.Is(err, common.ErrFutureAGIDecrypt) {
			t.Fatalf("%s = %v", tc.name, err)
		}
	}
	clearFutureAGIDAOKeyEnvs(t)
	t.Setenv(common.EnvRAGFlowSecretKey, "legacy-app-secret-value")
	_ = d.SaveByTenantID(ctx, db, &entity.TenantFutureAGI{TenantID: "t1", APIKey: "k1", SecretKey: "s1", Endpoint: "https://api.futureagi.com", ProjectName: "p"})
	t.Setenv(common.EnvRAGFlowConnectorKey, testConnectorKey)
	if got, err := d.GetByTenantID(ctx, db, "t1"); err != nil || got.APIKey != "k1" {
		t.Fatalf("precedence read = (%+v, %v)", got, err)
	}
	clearFutureAGIDAOKeyEnvs(t)
	t.Setenv(common.EnvRAGFlowFutureAGIKey, testConnectorKey)
	_ = d.SaveByTenantID(ctx, db, &entity.TenantFutureAGI{TenantID: "t2", APIKey: "k2", SecretKey: "s2", Endpoint: "https://api.futureagi.com", ProjectName: "p"})
	t.Setenv(common.EnvRAGFlowFutureAGIKeyPrevious, testConnectorKey)
	t.Setenv(common.EnvRAGFlowFutureAGIKey, testFutureAGISecondKey)
	if got, err := d.GetByTenantID(ctx, db, "t2"); err != nil || got.APIKey != "k2" {
		t.Fatalf("_PREVIOUS read = (%+v, %v)", got, err)
	}
}
