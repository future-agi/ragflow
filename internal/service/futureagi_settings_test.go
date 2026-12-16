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

package service

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ragflow/internal/common"
	"ragflow/internal/dao"
	"ragflow/internal/entity"
	"ragflow/internal/permission"
)

func TestFutureAGISettingsTenantIsolation(t *testing.T) {
	useFutureAGITestDB(t)
	verifier := &stubFutureAGIVerifier{}
	svc := &FutureAGIService{futureAGIDAO: dao.NewFutureAGI(), verifier: verifier}
	member := permission.WithIdentity(t.Context(), "user-1", "tenant-1")
	req := FutureAGISettings{APIKey: "api-1234", SecretKey: "secret-5678", ProjectName: "project"}
	if _, _, err := svc.SetAPIKey(member, req); err != nil {
		t.Fatal(err)
	}
	for _, ctx := range []context.Context{
		t.Context(),
		permission.WithIdentity(t.Context(), "user-1", "tenant-2"),
		permission.WithIdentity(t.Context(), "outsider", "tenant-1"),
	} {
		if _, _, err := svc.SetAPIKey(ctx, req); err == nil {
			t.Fatal("unauthorized save succeeded")
		}
		if _, _, _, err := svc.GetAPIKey(ctx); err == nil {
			t.Fatal("unauthorized read succeeded")
		}
		if _, _, _, err := svc.DeleteAPIKey(ctx); err == nil {
			t.Fatal("unauthorized delete succeeded")
		}
	}
	if verifier.calls != 1 {
		t.Fatalf("unauthorized request reached collector: calls=%d", verifier.calls)
	}
	var rawAPI, rawSecret string
	if err := dao.DB.Raw("SELECT api_key FROM tenant_futureagi WHERE tenant_id = ?", "tenant-1").Scan(&rawAPI).Error; err != nil {
		t.Fatal(err)
	}
	if err := dao.DB.Raw("SELECT secret_key FROM tenant_futureagi WHERE tenant_id = ?", "tenant-1").Scan(&rawSecret).Error; err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rawAPI, common.FutureAGICredentialsPrefix) || rawAPI == req.APIKey || strings.Contains(rawAPI, req.APIKey) {
		t.Fatalf("stored api_key column %q must be encrypted and must not contain submitted key", rawAPI)
	}
	if !strings.HasPrefix(rawSecret, common.FutureAGICredentialsPrefix) || rawSecret == req.SecretKey || strings.Contains(rawSecret, req.SecretKey) {
		t.Fatalf("stored secret_key column %q must be encrypted and must not contain submitted key", rawSecret)
	}
	row, err := dao.NewFutureAGI().GetByTenantID(member, dao.DB, "tenant-1")
	if err != nil || row == nil || row.APIKey != req.APIKey || row.SecretKey != req.SecretKey {
		t.Fatal("tenant configuration did not decrypt to submitted keys")
	}
	if client := futureAGIClientForTenant(member, "tenant-2"); client != nil {
		t.Fatal("another tenant inherited the exporter")
	}
	if got, err := dao.NewFutureAGI().GetByTenantID(member, dao.DB, "user-1"); err != nil || got != nil {
		t.Fatal("settings were stored against the user instead of the tenant")
	}
}

func TestFutureAGISettingsRetainKeysOnlyForSameEndpoint(t *testing.T) {
	useFutureAGITestDB(t)
	svc := &FutureAGIService{futureAGIDAO: dao.NewFutureAGI(), verifier: &stubFutureAGIVerifier{}}
	ctx := permission.WithIdentity(t.Context(), "user-1", "tenant-1")
	if _, _, err := svc.SetAPIKey(ctx, FutureAGISettings{APIKey: "api-1234", SecretKey: "secret-5678", ProjectName: "project"}); err != nil {
		t.Fatal(err)
	}
	info, _, err := svc.SetAPIKey(ctx, FutureAGISettings{ProjectName: "updated", Redact: true})
	if err != nil || info == nil || info.SecretKey != "****5678" || !info.Redact {
		t.Fatalf("retain keys: info=%+v err=%v", info, err)
	}
	if _, code, err := svc.SetAPIKey(ctx, FutureAGISettings{ProjectName: "updated", Endpoint: "https://other.example"}); err == nil || code != common.CodeDataError {
		t.Fatal("retained keys sent to a new destination")
	}
	var storedSecret string
	if err := dao.DB.Raw("SELECT secret_key FROM tenant_futureagi WHERE tenant_id = ?", "tenant-1").Scan(&storedSecret).Error; err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(storedSecret, common.FutureAGICredentialsPrefix) || storedSecret == "secret-5678" || strings.Contains(storedSecret, "secret-5678") {
		t.Fatalf("stored secret_key column %q must stay encrypted", storedSecret)
	}
	row, _ := dao.NewFutureAGI().GetByTenantID(ctx, dao.DB, "tenant-1")
	if row.SecretKey != "secret-5678" || row.Endpoint != FutureAGIDefaultEndpoint {
		t.Fatal("rejected update changed credentials")
	}
}

func TestFutureAGISettingsRejectUnsafeURLParts(t *testing.T) {
	useFutureAGITestDB(t)
	verifier := &stubFutureAGIVerifier{}
	svc := &FutureAGIService{futureAGIDAO: dao.NewFutureAGI(), verifier: verifier}
	ctx := permission.WithIdentity(t.Context(), "user-1", "tenant-1")
	for _, endpoint := range []string{"file:///etc/passwd", "https://user:pass@example.com", "https://example.com?key=secret", "https://example.com#fragment", "http://:80"} {
		if _, code, err := svc.SetAPIKey(ctx, FutureAGISettings{APIKey: "a", SecretKey: "b", ProjectName: "p", Endpoint: endpoint}); err == nil || code != common.CodeDataError {
			t.Fatalf("accepted endpoint %q", endpoint)
		}
	}
	if verifier.calls != 0 {
		t.Fatal("invalid endpoint reached verifier")
	}
}

func TestFutureAGICollectorDoesNotFollowRedirects(t *testing.T) {
	t.Setenv(common.EnvAllowAnyHost, "true")
	var followed atomic.Bool
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { followed.Store(true) }))
	defer destination.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL, http.StatusTemporaryRedirect)
	}))
	defer source.Close()
	client := &FutureAGIClient{Endpoint: source.URL, APIKey: "private-api", SecretKey: "private-secret"}
	err := client.post(t.Context(), []byte(`{"resourceSpans":[]}`))
	if err == nil || followed.Load() || strings.Contains(err.Error(), "private") {
		t.Fatalf("redirect behavior: followed=%v err=%v", followed.Load(), err)
	}
	if err := (defaultFutureAGIVerifier{}).Verify(t.Context(), source.URL, "a", "b"); err == nil {
		t.Fatal("redirect accepted during verification")
	}
}

func TestFutureAGIShutdownCancelsSlowDelivery(t *testing.T) {
	t.Setenv(common.EnvAllowAnyHost, "true")
	entered := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(entered); <-release }))
	defer srv.Close()
	defer close(release)
	client := NewFutureAGIClient(srv.URL, "a", "b", "p", false)
	client.enqueue([]byte(`{"resourceSpans":[]}`))
	<-entered
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := client.Shutdown(ctx); err == nil {
		t.Fatal("expected bounded flush timeout")
	}
	select {
	case <-client.stopped:
	case <-time.After(time.Second):
		t.Fatal("worker survived shutdown deadline")
	}
}

func TestFutureAGIQueueBudgets(t *testing.T) {
	client := &FutureAGIClient{events: make(chan []byte, 1)}
	client.enqueue(make([]byte, futureAGIMaxBodyBytes+1))
	if len(client.events) != 0 || client.dropped.Load() != 1 {
		t.Fatal("oversized trace entered queue")
	}
	before := futureAGIQueuedBytes.Load()
	futureAGIQueuedBytes.Store(futureAGIMaxQueueBytes)
	defer futureAGIQueuedBytes.Store(before)
	client.enqueue([]byte("trace"))
	if len(client.events) != 0 || client.dropped.Load() != 2 {
		t.Fatal("global queue budget exceeded")
	}
}

func TestFutureAGIClientCacheBound(t *testing.T) {
	useFutureAGITestDB(t)
	// Populate only the map to exercise eviction without creating hundreds of workers.
	futureAGIClients.Lock()
	original := futureAGIClients.byTenant
	futureAGIClients.byTenant = map[string]*FutureAGIClient{}
	for i := 0; i < futureAGIMaxClients; i++ {
		stopped := make(chan struct{})
		close(stopped)
		futureAGIClients.byTenant[strings.Repeat("x", i+1)] = &FutureAGIClient{stop: make(chan struct{}), stopped: stopped}
	}
	futureAGIClients.Unlock()
	defer func() {
		forgetFutureAGIClient("tenant-1")
		futureAGIClients.Lock()
		futureAGIClients.byTenant = original
		futureAGIClients.Unlock()
	}()
	if err := dao.DB.Create(&entity.TenantFutureAGI{TenantID: "tenant-1", APIKey: "a", SecretKey: "b", ProjectName: "p"}).Error; err != nil {
		t.Fatal(err)
	}
	if futureAGIClientForTenant(t.Context(), "tenant-1") == nil {
		t.Fatal("missing client")
	}
	futureAGIClients.Lock()
	n := len(futureAGIClients.byTenant)
	futureAGIClients.Unlock()
	if n != futureAGIMaxClients {
		t.Fatalf("cache size=%d", n)
	}
}

func TestFutureAGISettingsEncryptsAtRestAndExportsDecryptedKeys(t *testing.T) {
	useFutureAGITestDB(t)
	sink, srv := newFakeCollector(t, http.StatusOK)
	svc := NewFutureAGIService()
	ctx := permission.WithIdentity(t.Context(), "user-1", "tenant-1")

	info, code, err := svc.SetAPIKey(ctx, FutureAGISettings{
		APIKey:      "fi-api-plain-1234",
		SecretKey:   "fi-secret-plain-5678",
		ProjectName: "proj-enc",
		Endpoint:    srv.URL,
	})
	if err != nil || code != common.CodeSuccess || info == nil {
		t.Fatalf("SetAPIKey: info=%+v code=%v err=%v", info, code, err)
	}
	if info.APIKey != "****1234" || info.SecretKey != "****5678" {
		t.Fatalf("masked keys = %+v", info)
	}

	var stored struct {
		APIKey    string `gorm:"column:api_key"`
		SecretKey string `gorm:"column:secret_key"`
	}
	if err := dao.DB.Raw("SELECT api_key, secret_key FROM tenant_futureagi WHERE tenant_id = ?", "tenant-1").Scan(&stored).Error; err != nil {
		t.Fatal(err)
	}
	for label, col := range map[string]string{"api_key": stored.APIKey, "secret_key": stored.SecretKey} {
		if !strings.HasPrefix(col, common.FutureAGICredentialsPrefix) || strings.Contains(col, "plain") {
			t.Fatalf("stored %s = %q, want encrypted column without plaintext", label, col)
		}
	}

	client := futureAGIClientForTenant(t.Context(), "tenant-1")
	if client == nil {
		t.Fatal("expected cached exporter client from encrypted DB row")
	}
	runSampleTurn(client, nil)
	// Request 1 was verifier.Verify inside SetAPIKey; request 2 is the exported turn.
	sink.wait(t, 2)
	sink.mu.Lock()
	h := sink.headers[1].Clone()
	sink.mu.Unlock()
	if h.Get("X-Api-Key") != "fi-api-plain-1234" || h.Get("X-Secret-Key") != "fi-secret-plain-5678" {
		t.Fatalf("collector headers = api:%q secret:%q, want decrypted plaintext keys", h.Get("X-Api-Key"), h.Get("X-Secret-Key"))
	}

	// Rotating both keys produces new ciphertext and exports with the new credentials.
	if _, code, err := svc.SetAPIKey(ctx, FutureAGISettings{
		APIKey:      "fi-api-rotated-abcd",
		SecretKey:   "fi-secret-rotated-efgh",
		ProjectName: "proj-enc",
		Endpoint:    srv.URL,
	}); err != nil || code != common.CodeSuccess {
		t.Fatalf("rotate SetAPIKey: code=%v err=%v", code, err)
	}
	rotatedClient := futureAGIClientForTenant(t.Context(), "tenant-1")
	if rotatedClient == nil {
		t.Fatal("expected client after rotation")
	}
	runSampleTurn(rotatedClient, nil)
	// Request 3 was verifier.Verify on rotation; request 4 is the rotated export.
	sink.wait(t, 4)
	sink.mu.Lock()
	hRotated := sink.headers[3].Clone()
	sink.mu.Unlock()
	if hRotated.Get("X-Api-Key") != "fi-api-rotated-abcd" || hRotated.Get("X-Secret-Key") != "fi-secret-rotated-efgh" {
		t.Fatalf("rotated headers = api:%q secret:%q", hRotated.Get("X-Api-Key"), hRotated.Get("X-Secret-Key"))
	}
}

func TestFutureAGISettingsFailClosedAndRecoverOnKeyLoss(t *testing.T) {
	useFutureAGITestDB(t)
	verifier := &stubFutureAGIVerifier{}
	svc := &FutureAGIService{futureAGIDAO: dao.NewFutureAGI(), verifier: verifier}
	ctx := permission.WithIdentity(t.Context(), "user-1", "tenant-1")

	// Saving with no encryption key fails closed before calling verifier or writing DB.
	t.Setenv(common.EnvRAGFlowConnectorKey, "")
	if _, code, err := svc.SetAPIKey(ctx, FutureAGISettings{APIKey: "api-1234", SecretKey: "sec-5678", ProjectName: "proj"}); !errors.Is(err, common.ErrFutureAGIKeyNotSet) || code != common.CodeServerError {
		t.Fatalf("SetAPIKey without key: code=%v err=%v", code, err)
	}
	if verifier.calls != 0 {
		t.Fatalf("verifier called %d times without encryption key", verifier.calls)
	}
	var count int64
	if err := dao.DB.Model(&entity.TenantFutureAGI{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("DB row count = %d (err=%v), want 0", count, err)
	}

	// Save with key active, then simulate lost/wrong encryption key.
	t.Setenv(common.EnvRAGFlowConnectorKey, testFutureAGIConnectorKey)
	if _, _, err := svc.SetAPIKey(ctx, FutureAGISettings{APIKey: "api-1234", SecretKey: "sec-5678", ProjectName: "proj"}); err != nil {
		t.Fatal(err)
	}
	t.Setenv(common.EnvRAGFlowConnectorKey, "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=")

	if _, _, _, err := svc.GetAPIKey(ctx); !errors.Is(err, common.ErrFutureAGIDecrypt) {
		t.Fatalf("GetAPIKey with wrong key = %v, want ErrFutureAGIDecrypt", err)
	}
	if client := futureAGIClientForTenant(t.Context(), "tenant-1"); client != nil {
		t.Fatal("futureAGIClientForTenant must return nil when decryption fails")
	}
	// Partial retain update must fail cleanly when existing keys cannot be decrypted.
	if _, code, err := svc.SetAPIKey(ctx, FutureAGISettings{ProjectName: "proj-2"}); !errors.Is(err, common.ErrFutureAGIDecrypt) || code != common.CodeServerError {
		t.Fatalf("partial retain update with wrong key: code=%v err=%v", code, err)
	}
	// Replacing both keys explicitly recovers the tenant config under the new key.
	if info, code, err := svc.SetAPIKey(ctx, FutureAGISettings{APIKey: "new-api-9999", SecretKey: "new-sec-8888", ProjectName: "proj-2"}); err != nil || code != common.CodeSuccess || info.SecretKey != "****8888" {
		t.Fatalf("replace both keys with new key: info=%+v code=%v err=%v", info, code, err)
	}
	// Delete succeeds even when the active encryption key is removed.
	t.Setenv(common.EnvRAGFlowConnectorKey, "")
	if ok, code, _, err := svc.DeleteAPIKey(ctx); !ok || code != common.CodeSuccess || err != nil {
		t.Fatalf("DeleteAPIKey without key: ok=%v code=%v err=%v", ok, code, err)
	}
}
