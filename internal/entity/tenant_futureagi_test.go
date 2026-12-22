// Copyright 2026 The InfiniFlow Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.
package entity

import (
	"errors"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
	"ragflow/internal/common"
	"strings"
	"testing"
)

func TestTenantFutureAGIBeforeCreateEncryptsAndFailsClosed(t *testing.T) {
	for _, k := range []string{common.EnvRAGFlowFutureAGIKey, common.EnvRAGFlowConnectorKey, common.EnvRAGFlowSecretKey, common.EnvRAGFlowFutureAGIKeyPrevious, common.EnvRAGFlowConnectorKeyPrevious, common.EnvRAGFlowSecretKeyPrevious} {
		t.Setenv(k, "")
	}
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil || db.AutoMigrate(&TenantFutureAGI{}) != nil {
		t.Fatalf("open/migrate: %v", err)
	}
	row := TenantFutureAGI{TenantID: "tenant-1", APIKey: "plain-api", SecretKey: "plain-sec", Endpoint: "https://api.futureagi.com", ProjectName: "proj"}
	if err := db.Create(&row).Error; !errors.Is(err, common.ErrFutureAGIKeyNotSet) {
		t.Fatalf("create without key = %v", err)
	}
	t.Setenv(common.EnvRAGFlowFutureAGIKey, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")
	if err := db.Create(&row).Error; err != nil {
		t.Fatal(err)
	}
	var s struct{ APIKey, SecretKey string }
	if err := db.Raw("SELECT api_key, secret_key FROM tenant_futureagi WHERE tenant_id = ?", "tenant-1").Scan(&s).Error; err != nil {
		t.Fatal(err)
	}
	for col, val := range map[string]string{common.FutureAGIAPIKeyColumn: s.APIKey, common.FutureAGISecretKeyColumn: s.SecretKey} {
		if !strings.HasPrefix(val, common.FutureAGICredentialsPrefix) || strings.Contains(val, "plain-") {
			t.Fatalf("%s = %q", col, val)
		}
		if dec, err := common.DecryptFutureAGISecret(val, "tenant-1", col, "https://api.futureagi.com"); err != nil || !strings.HasPrefix(dec, "plain-") {
			t.Fatalf("decrypt %s: (%q, %v)", col, dec, err)
		}
	}
}
