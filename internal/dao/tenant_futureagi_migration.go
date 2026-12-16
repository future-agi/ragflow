// Copyright 2026 The InfiniFlow Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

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
	Endpoint  string `gorm:"column:endpoint"`
}

// migrateFutureAGICredentials encrypts legacy plaintext rows and re-seals rows
// encrypted with a non-primary key. When no primary key is set, it logs a
// warning if plaintext rows exist and returns nil so startup never fails.
func migrateFutureAGICredentials(ctx context.Context, db *gorm.DB) error {
	if !db.WithContext(ctx).Migrator().HasTable("tenant_futureagi") {
		return nil
	}
	silentDB := db.WithContext(ctx).Session(&gorm.Session{Logger: db.Logger.LogMode(logger.Silent)})
	primaryKey, err := common.FutureAGIKey()
	if err != nil {
		return err
	}
	if primaryKey == nil {
		var n int64
		if err := silentDB.Table("tenant_futureagi").Where("(api_key <> ? AND api_key NOT LIKE ?) OR (secret_key <> ? AND secret_key NOT LIKE ?)", "", "enc:%", "", "enc:%").Count(&n).Error; err != nil {
			return err
		}
		if n > 0 {
			common.Warn("Skipping Future AGI credential encryption migration: no encryption key configured; set "+common.EnvRAGFlowFutureAGIKey+", "+common.EnvRAGFlowConnectorKey+", or "+common.EnvRAGFlowSecretKey+" to encrypt saved keys", zap.Int64("tenants", n))
		}
		return nil
	}
	var encryptedPlain, resealed int
	var lastID string
	for first := true; ; first = false {
		var rows []futureAGIMigrationRow
		q := silentDB.Table("tenant_futureagi").Select("tenant_id", "api_key", "secret_key", "endpoint").Order("tenant_id ASC").Limit(futureAGICredentialsMigrationBatchSize)
		if !first {
			q = q.Where("tenant_id > ?", lastID)
		}
		if err := q.Find(&rows).Error; err != nil {
			return err
		}
		if len(rows) == 0 {
			break
		}
		lastID = rows[len(rows)-1].TenantID
		for _, r := range rows {
			newAPI, apiChg, apiPlain := migrateFutureAGIColumn(r.TenantID, common.FutureAGIAPIKeyColumn, r.Endpoint, r.APIKey)
			newSec, secChg, secPlain := migrateFutureAGIColumn(r.TenantID, common.FutureAGISecretKeyColumn, r.Endpoint, r.SecretKey)
			if !apiChg && !secChg {
				continue
			}
			ok, err := updateFutureAGICredentialsIfUnchanged(ctx, db, r.TenantID, r.APIKey, r.SecretKey, r.Endpoint, newAPI, newSec)
			if err != nil {
				return fmt.Errorf("update tenant %q Future AGI credentials: %w", r.TenantID, err)
			}
			if ok && (apiPlain || secPlain) {
				encryptedPlain++
			} else if ok {
				resealed++
			}
		}
		if len(rows) < futureAGICredentialsMigrationBatchSize {
			break
		}
	}
	if encryptedPlain > 0 {
		common.Info("Encrypted Future AGI credentials", zap.Int("tenants", encryptedPlain))
	}
	if resealed > 0 {
		common.Info("Re-encrypted Future AGI credentials with primary key", zap.Int("tenants", resealed))
	}
	return nil
}
func migrateFutureAGIColumn(tenantID, column, endpoint, current string) (string, bool, bool) {
	if current == "" {
		return current, false, false
	}
	wasPlain, plain := !common.HasEncryptedFutureAGISecret(current), current
	if !wasPlain {
		var usedPrimary bool
		var err error
		if plain, usedPrimary, err = common.DecryptFutureAGISecretWithStatus(current, tenantID, column, endpoint); err != nil {
			common.Warn("Skipping Future AGI credential re-encryption", zap.String("tenant_id", tenantID), zap.String("column", column), zap.Error(err))
			return current, false, false
		}
		if usedPrimary {
			return current, false, false
		}
	}
	enc, err := common.EncryptFutureAGISecret(plain, tenantID, column, endpoint)
	if err != nil {
		common.Warn("Skipping Future AGI credential encryption", zap.String("tenant_id", tenantID), zap.String("column", column), zap.Error(err))
		return current, false, false
	}
	return enc, true, wasPlain
}
func updateFutureAGICredentialsIfUnchanged(ctx context.Context, db *gorm.DB, tenantID, oldAPI, oldSecret, endpoint, newAPI, newSecret string) (bool, error) {
	res := db.WithContext(ctx).Session(&gorm.Session{Logger: db.Logger.LogMode(logger.Silent)}).Table("tenant_futureagi").
		Where("tenant_id = ? AND api_key = ? AND secret_key = ? AND endpoint = ?", tenantID, oldAPI, oldSecret, endpoint).
		Updates(map[string]any{"api_key": newAPI, "secret_key": newSecret})
	return res.RowsAffected == 1, res.Error
}
