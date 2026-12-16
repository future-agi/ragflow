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
	"fmt"

	"go.uber.org/zap"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"ragflow/internal/common"
)

const futureAGICredentialsMigrationBatchSize = 256

type futureAGIMigrationRow struct {
	TenantID  string `gorm:"column:tenant_id"`
	APIKey    string `gorm:"column:api_key"`
	SecretKey string `gorm:"column:secret_key"`
}

// migrateFutureAGICredentials encrypts any legacy plaintext api_key or
// secret_key rows in tenant_futureagi in place. Already-encrypted rows are left
// untouched, so repeated runs are idempotent.
func migrateFutureAGICredentials(ctx context.Context, db *gorm.DB) error {
	if !db.WithContext(ctx).Migrator().HasTable("tenant_futureagi") {
		return nil
	}

	silentDB := db.WithContext(ctx).Session(&gorm.Session{Logger: db.Logger.LogMode(logger.Silent)})
	var migrated int
	var lastTenantID string
	firstBatch := true

	for {
		var rows []futureAGIMigrationRow
		query := silentDB.Table("tenant_futureagi").
			Select("tenant_id", "api_key", "secret_key").
			Order("tenant_id ASC").
			Limit(futureAGICredentialsMigrationBatchSize)
		if !firstBatch {
			query = query.Where("tenant_id > ?", lastTenantID)
		}
		if err := query.Find(&rows).Error; err != nil {
			return err
		}
		if len(rows) == 0 {
			break
		}
		firstBatch = false
		lastTenantID = rows[len(rows)-1].TenantID

		for _, row := range rows {
			apiNeedsEncrypt := row.APIKey != "" && !common.HasEncryptedFutureAGISecret(row.APIKey)
			secretNeedsEncrypt := row.SecretKey != "" && !common.HasEncryptedFutureAGISecret(row.SecretKey)
			if !apiNeedsEncrypt && !secretNeedsEncrypt {
				continue
			}

			newAPIKey := row.APIKey
			if apiNeedsEncrypt {
				enc, err := common.EncryptFutureAGISecret(row.APIKey)
				if err != nil {
					return fmt.Errorf("encrypt tenant %q Future AGI api_key: %w", row.TenantID, err)
				}
				newAPIKey = enc
			}
			newSecretKey := row.SecretKey
			if secretNeedsEncrypt {
				enc, err := common.EncryptFutureAGISecret(row.SecretKey)
				if err != nil {
					return fmt.Errorf("encrypt tenant %q Future AGI secret_key: %w", row.TenantID, err)
				}
				newSecretKey = enc
			}

			updated, err := updateFutureAGICredentialsIfUnchanged(ctx, db, row.TenantID, row.APIKey, row.SecretKey, newAPIKey, newSecretKey)
			if err != nil {
				return fmt.Errorf("update tenant %q Future AGI credentials: %w", row.TenantID, err)
			}
			if updated {
				migrated++
			}
		}
		if len(rows) < futureAGICredentialsMigrationBatchSize {
			break
		}
	}

	if migrated > 0 {
		common.Info("Encrypted Future AGI credentials", zap.Int("tenants", migrated))
	}
	return nil
}

// updateFutureAGICredentialsIfUnchanged writes encrypted columns only while the
// row still holds the exact plaintext read earlier, avoiding lost updates.
func updateFutureAGICredentialsIfUnchanged(ctx context.Context, db *gorm.DB, tenantID, oldAPI, oldSecret, newAPI, newSecret string) (bool, error) {
	result := db.WithContext(ctx).Session(&gorm.Session{Logger: db.Logger.LogMode(logger.Silent)}).
		Table("tenant_futureagi").
		Where("tenant_id = ? AND api_key = ? AND secret_key = ?", tenantID, oldAPI, oldSecret).
		Updates(map[string]any{
			"api_key":    newAPI,
			"secret_key": newSecret,
		})
	return result.RowsAffected == 1, result.Error
}
