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

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"

	"ragflow/internal/common"
	"ragflow/internal/entity"
)

// FutureAGIDAO is the data access object for tenant Future AGI credentials.
type FutureAGIDAO struct{}

// NewFutureAGI creates a new Future AGI DAO.
func NewFutureAGI() *FutureAGIDAO {
	return &FutureAGIDAO{}
}

// GetByTenantID returns the tenant's row with decrypted keys, or (nil, nil)
// when there is none.
func (dao *FutureAGIDAO) GetByTenantID(ctx context.Context, db *gorm.DB, tenantID string) (*entity.TenantFutureAGI, error) {
	var row entity.TenantFutureAGI
	err := db.WithContext(ctx).Where("tenant_id = ?", tenantID).First(&row).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, err
	}
	apiKey, err := common.DecryptFutureAGISecret(row.APIKey, row.TenantID, common.FutureAGIAPIKeyColumn, row.Endpoint)
	if err != nil {
		return nil, err
	}
	secretKey, err := common.DecryptFutureAGISecret(row.SecretKey, row.TenantID, common.FutureAGISecretKeyColumn, row.Endpoint)
	if err != nil {
		return nil, err
	}
	row.APIKey = apiKey
	row.SecretKey = secretKey
	return &row, nil
}

// SaveByTenantID encrypts APIKey and SecretKey at rest, then inserts or updates
// the tenant's row without mutating the caller's struct.
func (dao *FutureAGIDAO) SaveByTenantID(ctx context.Context, db *gorm.DB, row *entity.TenantFutureAGI) error {
	if row == nil {
		return errors.New("tenant Future AGI row is nil")
	}
	encAPIKey, err := common.EncryptFutureAGISecret(row.APIKey, row.TenantID, common.FutureAGIAPIKeyColumn, row.Endpoint)
	if err != nil {
		return err
	}
	encSecretKey, err := common.EncryptFutureAGISecret(row.SecretKey, row.TenantID, common.FutureAGISecretKeyColumn, row.Endpoint)
	if err != nil {
		return err
	}
	stored := *row
	stored.APIKey = encAPIKey
	stored.SecretKey = encSecretKey
	return db.WithContext(ctx).Session(&gorm.Session{
		Logger:    db.Logger.LogMode(logger.Silent),
		SkipHooks: true,
	}).Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "tenant_id"}},
		DoUpdates: clause.Assignments(map[string]any{
			"api_key":      stored.APIKey,
			"secret_key":   stored.SecretKey,
			"endpoint":     stored.Endpoint,
			"project_name": stored.ProjectName,
			"redact":       stored.Redact,
		}),
	}).Create(&stored).Error
}

// DeleteByTenantID removes the tenant's row. It returns gorm.ErrRecordNotFound
// when there is none.
func (dao *FutureAGIDAO) DeleteByTenantID(ctx context.Context, db *gorm.DB, tenantID string) error {
	res := db.WithContext(ctx).Where("tenant_id = ?", tenantID).Delete(&entity.TenantFutureAGI{})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return gorm.ErrRecordNotFound
	}
	return nil
}
