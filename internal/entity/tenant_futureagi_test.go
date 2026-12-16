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

package entity

import (
	"errors"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"ragflow/internal/common"
)

func setupTenantFutureAGIEntityDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&TenantFutureAGI{}); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestTenantFutureAGIBeforeCreateEncryptsAndFailsClosed(t *testing.T) {
	t.Setenv(common.EnvRAGFlowFutureAGIKey, "")
	t.Setenv(common.EnvRAGFlowConnectorKey, "")
	t.Setenv(common.EnvRAGFlowSecretKey, "")
	db := setupTenantFutureAGIEntityDB(t)

	err := db.Create(&TenantFutureAGI{
		TenantID:    "tenant-1",
		APIKey:      "plain-api-key",
		SecretKey:   "plain-secret-key",
		Endpoint:    "https://api.futureagi.com",
		ProjectName: "proj",
	}).Error
	if !errors.Is(err, common.ErrFutureAGIKeyNotSet) {
		t.Fatalf("create without key: got err=%v, want ErrFutureAGIKeyNotSet", err)
	}
	var count int64
	if err := db.Model(&TenantFutureAGI{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("failed create left rows: count=%d err=%v", count, err)
	}

	t.Setenv(common.EnvRAGFlowFutureAGIKey, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")
	if err := db.Create(&TenantFutureAGI{
		TenantID:    "tenant-1",
		APIKey:      "plain-api-key",
		SecretKey:   "plain-secret-key",
		Endpoint:    "https://api.futureagi.com",
		ProjectName: "proj",
	}).Error; err != nil {
		t.Fatalf("create with key: %v", err)
	}

	var stored struct {
		APIKey    string `gorm:"column:api_key"`
		SecretKey string `gorm:"column:secret_key"`
	}
	if err := db.Raw("SELECT api_key, secret_key FROM tenant_futureagi WHERE tenant_id = ?", "tenant-1").Scan(&stored).Error; err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stored.APIKey, common.FutureAGICredentialsPrefix) || strings.Contains(stored.APIKey, "plain-api-key") {
		t.Fatalf("stored api_key = %q, want encrypted enc:v1: value", stored.APIKey)
	}
	if !strings.HasPrefix(stored.SecretKey, common.FutureAGICredentialsPrefix) || strings.Contains(stored.SecretKey, "plain-secret-key") {
		t.Fatalf("stored secret_key = %q, want encrypted enc:v1: value", stored.SecretKey)
	}
}
