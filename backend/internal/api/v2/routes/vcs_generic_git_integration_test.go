// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/vcsdispatch"
	"github.com/michielvha/stackweaver/backend/internal/services/vcspoll"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	coreansible "github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/michielvha/stackweaver/core/services/vcs/gitfixture"
	"golang.org/x/crypto/ssh"
)

type genericGitFixture struct {
	*vcsInstallAuthzFixture
	otherManager string
}

func genericGitRouter(t *testing.T) *genericGitFixture {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL must name the isolated test database")
	}
	db, err := dbtest.Open(t, dsn, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEV_INSECURE_KEY", "1")
	t.Setenv("ENCRYPTION_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	t.Setenv("STORAGE_BACKEND", "disabled")
	org := models.Organization{ID: uuid.New(), Name: "generic-git-" + uuid.NewString()}
	other := models.Organization{ID: uuid.New(), Name: "generic-git-other-" + uuid.NewString()}
	f := &genericGitFixture{vcsInstallAuthzFixture: &vcsInstallAuthzFixture{org: org, otherOrg: other}}
	for _, organization := range []models.Organization{org, other} {
		if err := db.Create(&organization).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := db.Where("id = ?", organization.ID).Delete(&models.Organization{}).Error; err != nil {
				t.Error(err)
			}
		})
	}
	keys := apikey.NewService(repository.NewAPIKeyRepository(db), repository.NewOrganizationRepository(db),
		repository.NewProjectRepository(db), repository.NewTeamRepository(db))
	for _, caller := range []struct {
		org   models.Organization
		admin bool
		dest  *string
	}{{org, true, &f.manager}, {org, false, &f.member}, {other, true, &f.otherManager}} {
		user := models.User{ID: uuid.New(), ZitadelSubject: uuid.NewString(), Email: uuid.NewString() + "@example.test"}
		if err := db.Create(&user).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := db.Where("user_id = ?", user.ID).Delete(&models.TeamMember{}).Error; err != nil {
				t.Error(err)
			}
			if err := db.Where("user_id = ?", user.ID).Delete(&models.APIKey{}).Error; err != nil {
				t.Error(err)
			}
			if err := db.Where("id = ?", user.ID).Delete(&models.User{}).Error; err != nil {
				t.Error(err)
			}
		})
		team := models.Team{ID: uuid.New(), Name: uuid.NewString(), OrganizationID: caller.org.ID}
		for _, row := range []any{
			&team, &models.TeamMember{UserID: user.ID, TeamID: team.ID},
			&models.TeamOrganizationAccess{TeamID: team.ID, ManageVCSSettings: caller.admin, ManageModules: caller.admin},
		} {
			if err := db.Create(row).Error; err != nil {
				t.Fatal(err)
			}
		}
		if _, *caller.dest, err = keys.CreateUserToken(user.ID, "git-test", nil); err != nil {
			t.Fatal(err)
		}
	}
	authService := auth.NewService(repository.NewUserRepository(db))
	authService.SetAPIKeyService(keys)
	gin.SetMode(gin.TestMode)
	f.h = &goldenHarness{db: db, router: buildHarnessRouter(t, db, authService, identityFromEnv())}
	return f
}

func TestGenericGitCreateTestAndBranches(t *testing.T) {
	t.Setenv("STACKWEAVER_VCS_PRIVATE_HOSTS", "127.0.0.1")
	previousKey := strings.Repeat("ba", 32)
	t.Setenv("ENCRYPTION_KEY_PREVIOUS", previousKey)
	server := gitfixture.NewHTTPS(t)
	const secret = "test-credential-used-only-by-git"
	const repo = "team/infra/network.git"
	gitfixture.NewRepo(t, server.Root, repo).Commit(nil)
	server.Protect("git", secret)
	f := genericGitRouter(t)
	path := vcsInstallPath(f.org.Name, "/vcs-connections")
	attributes := map[string]any{
		"provider": "git", "account_name": "Infrastructure", "auth-method": "token",
		"url": server.Address, "ca-certificate": server.CA, "token": secret, "test-repository": repo,
	}
	create := func(path, key string, want int) string {
		t.Helper()
		w := f.doBody(t, http.MethodPost, path, key, gitDocument(t, "vcs-connections", attributes))
		if w.Code != want || strings.Contains(w.Body.String(), secret) {
			t.Fatalf("create status %d, want %d, response %s", w.Code, want, strings.ReplaceAll(w.Body.String(), secret, "[redacted]"))
		}
		return w.Body.String()
	}
	create(path, f.member, http.StatusForbidden)
	otherPath := vcsInstallPath(f.otherOrg.Name, "/vcs-connections")
	create(otherPath, f.manager, http.StatusNotFound)
	if got := len(server.Requests()); got != 0 {
		t.Fatalf("unauthorized callers made %d remote requests", got)
	}
	var raw string
	log := captureLog(t, func() {
		raw = create(path, f.manager, http.StatusCreated)
	})
	if strings.Contains(log, secret) {
		t.Fatal("the API logged the Git token")
	}
	var response struct {
		Data struct{ ID string } `json:"data"`
	}
	if err := json.Unmarshal([]byte(raw), &response); err != nil || response.Data.ID == "" {
		t.Fatalf("reading connection ID: %v", err)
	}
	attributes["account_name"] = "infrastructure"
	create(path, f.manager, http.StatusConflict)

	byID := "/api/v2/vcs-connections/" + response.Data.ID
	for _, req := range []struct {
		method, path, body, marker string
	}{
		{http.MethodGet, byID, "", "branch-listing"},
		{http.MethodGet, path, "", "supported-providers"},
		{http.MethodPost, byID + "/actions/test", gitDocument(t, "vcs-connection-tests", map[string]any{"repository": repo}), `"default-branch":"main"`},
		{http.MethodGet, byID + "/branches?repository=" + repo, "", `"id":"main"`},
	} {
		if req.path != path {
			before := len(server.Requests())
			denied := f.doBody(t, req.method, req.path, f.otherManager, req.body)
			if denied.Code != http.StatusNotFound || len(server.Requests()) != before {
				t.Fatalf("cross-organization %s %s = %d, want 404 without a Git request", req.method, req.path, denied.Code)
			}
		}
		w := f.doBody(t, req.method, req.path, f.manager, req.body)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), req.marker) || strings.Contains(w.Body.String(), secret) {
			t.Fatalf("%s %s: %d %s", req.method, req.path, w.Code, strings.ReplaceAll(w.Body.String(), secret, "[redacted]"))
		}
	}
	var events []models.AuditLog
	if err := f.h.db.Where("organization_id = ? AND resource_type = ? AND resource_ref = ?", f.org.ID, "vcs_connection", response.Data.ID).
		Find(&events).Error; err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("found %d Git connection audit events, want one", len(events))
	}
	auditJSON, err := json.Marshal(events)
	if err != nil || strings.Contains(string(auditJSON), secret) {
		t.Fatal("the audit event could not be read or carried the Git token")
	}
	limited := f.doBody(t, http.MethodPatch, byID, f.manager,
		`{"data":{"type":"vcs-connections","attributes":{"organization-scoped":false}}}`)
	if limited.Code != http.StatusOK || !strings.Contains(limited.Body.String(), `"organization-scoped":false`) ||
		!strings.Contains(limited.Body.String(), "branch-listing") {
		t.Fatalf("limiting a Generic Git connection = %d: %s", limited.Code, limited.Body)
	}
	for _, request := range []struct{ method, path, body string }{
		{http.MethodGet, byID + "/branches?repository=" + repo, ""},
		{http.MethodPost, byID + "/actions/test", gitDocument(t, "vcs-connection-tests", map[string]any{"repository": repo})},
		{http.MethodPost, byID + "/actions/activate-key", gitDocument(t, "vcs-connection-tests", map[string]any{"repository": repo})},
	} {
		before := len(server.Requests())
		denied := f.doBody(t, request.method, request.path, f.member, request.body)
		if denied.Code != http.StatusNotFound || len(server.Requests()) != before {
			t.Fatalf("%s %s = %d, want 404 before contacting the remote", request.method, request.path, denied.Code)
		}
	}
	allowed := f.doBody(t, http.MethodGet, byID+"/branches?repository="+repo, f.manager, "")
	if allowed.Code != http.StatusOK || !strings.Contains(allowed.Body.String(), `"id":"main"`) {
		t.Fatalf("listing branches of managed limited connection = %d: %s", allowed.Code, allowed.Body)
	}

	github := models.VCSConnection{OrganizationID: f.org.ID, Provider: models.VCSProviderGitHub, AccountName: "Hosted Git"}
	if err := f.h.db.Create(&github).Error; err != nil {
		t.Fatal(err)
	}
	wrongProvider := f.doBody(t, http.MethodPatch, "/api/v2/vcs-connections/"+github.ID.String(), f.manager,
		gitDocument(t, "vcs-connections", map[string]any{"token": "fixture"}))
	if wrongProvider.Code != http.StatusUnprocessableEntity {
		t.Fatalf("editing Generic Git credentials on GitHub = %d, want 422", wrongProvider.Code)
	}

	var remote models.VCSConnectionGitRemote
	if err := f.h.db.Where("vcs_connection_id = ?", response.Data.ID).Take(&remote).Error; err != nil {
		t.Fatal(err)
	}
	if remote.Secret == "" || strings.Contains(remote.Secret, secret) {
		t.Fatal("the stored credential is empty or plaintext")
	}
	key, err := crypto.DeriveKey(previousKey)
	if err != nil {
		t.Fatal(err)
	}
	previous, err := crypto.NewCryptoService(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := previous.Decrypt(remote.Secret); err == nil {
		t.Fatal("the API sealed a new credential with an open-only key")
	}
	sealed, err := previous.Encrypt(secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.h.db.Model(&remote).Update("secret", sealed).Error; err != nil {
		t.Fatal("storing the previous-key Git credential")
	}
	read := f.doBody(t, http.MethodGet, byID+"/branches?repository="+repo, f.manager, "")
	if read.Code != http.StatusOK || !strings.Contains(read.Body.String(), `"id":"main"`) {
		t.Fatalf("listing branches using a credential sealed with a previous key returned %d, want the main branch", read.Code)
	}

	if err := f.h.db.Model(&remote).Update("secret", "unreadable-ciphertext").Error; err != nil {
		t.Fatal(err)
	}
	requests := len(server.Requests())
	w := f.doBody(t, http.MethodPost, byID+"/actions/test", f.manager, gitDocument(t, "vcs-connection-tests", map[string]any{"repository": repo}))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"error-class":"auth"`) ||
		strings.Contains(w.Body.String(), "unreadable-ciphertext") || len(server.Requests()) != requests {
		t.Fatalf("unreadable ciphertext did not fail before contact, status %d", w.Code)
	}
}

func TestGenericGitRefusesUnsafeAddressBeforeContact(t *testing.T) {
	t.Setenv("STACKWEAVER_VCS_PRIVATE_HOSTS", "")
	server := gitfixture.NewHTTPS(t)
	f := genericGitRouter(t)
	path := vcsInstallPath(f.org.Name, "/vcs-connections")
	for _, address := range []string{
		"git://example.test", "https://git@example.test", "ssh://example.test",
		"https://example.test:0", "https://example.test:65536", "https://[::1]",
		server.Address,
	} {
		w := f.doBody(t, http.MethodPost, path, f.manager, gitDocument(t, "vcs-connections", map[string]any{
			"provider": "git", "account_name": "Infrastructure", "auth-method": "none",
			"url": address, "ca-certificate": server.CA, "test-repository": "infra.git",
		}))
		if w.Code != http.StatusUnprocessableEntity {
			t.Errorf("create with %q returned %d, want 422", address, w.Code)
		}
	}
	if got := len(server.Requests()); got != 0 {
		t.Fatalf("refused addresses made %d remote requests", got)
	}
	if n := f.connections(t); n != 0 {
		t.Fatalf("refusals created %d connections", n)
	}
}

func gitDocument(t *testing.T, kind string, attributes map[string]any) string {
	t.Helper()
	data, err := json.Marshal(document(kind, attributes))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestGenericGitScanAndTestSSH(t *testing.T) {
	t.Setenv("STACKWEAVER_VCS_PRIVATE_HOSTS", "127.0.0.1")
	server := gitfixture.NewSSH(t)
	gitfixture.NewRepo(t, server.Root, "infra.git").Commit(nil)
	f := genericGitRouter(t)
	path := vcsInstallPath(f.org.Name, "/vcs-connections")
	scan := gitDocument(t, "vcs-host-keys", map[string]any{"url": server.Address})
	if w := f.doBody(t, http.MethodPost, path+"/actions/scan-host-keys", f.member, scan); w.Code != http.StatusForbidden {
		t.Fatalf("member scan = %d, want 403", w.Code)
	}
	if server.Connections() != 0 {
		t.Fatal("the denied scan contacted Git")
	}
	for i := range 11 {
		w := f.doBody(t, http.MethodPost, path+"/actions/scan-host-keys", f.manager, scan)
		if i == 10 {
			if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
				t.Fatalf("scan beyond limit = %d, want 429 with Retry-After", w.Code)
			}
			break
		}
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "SHA256:") || !strings.Contains(w.Body.String(), strings.TrimSpace(server.KnownHosts())) {
			t.Fatalf("scan = %d %s", w.Code, w.Body.String())
		}
	}
	if f.connections(t) != 0 {
		t.Fatal("the scan stored a connection")
	}

	attrs := map[string]any{
		"provider": "git", "account_name": "SSH", "url": server.Address,
		"auth-method": "ssh_key", "generate-key": true,
	}
	create := func(want int) *httptest.ResponseRecorder {
		t.Helper()
		w := f.doBody(t, http.MethodPost, path, f.manager, gitDocument(t, "vcs-connections", attrs))
		if w.Code != want {
			t.Fatalf("create = %d, want %d: %s", w.Code, want, w.Body.String())
		}
		return w
	}
	create(http.StatusUnprocessableEntity)
	attrs["known-hosts"] = strings.ReplaceAll(server.KnownHosts(), "127.0.0.1", "example.test")
	create(http.StatusUnprocessableEntity)
	attrs["known-hosts"] = server.KnownHosts()
	var created struct {
		Data struct {
			ID         string `json:"id"`
			Attributes struct {
				PublicKey  string  `json:"public-key"`
				VerifiedAt *string `json:"verified-at"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(create(http.StatusCreated).Body.Bytes(), &created); err != nil || created.Data.Attributes.PublicKey == "" ||
		created.Data.Attributes.VerifiedAt != nil {
		t.Fatalf("generated key response has wrong shape: %v", err)
	}
	server.Authorize(created.Data.Attributes.PublicKey)
	testURL := "/api/v2/vcs-connections/" + created.Data.ID + "/actions/test"
	body := gitDocument(t, "vcs-connection-tests", map[string]any{"repository": "infra.git"})
	before := server.Connections()
	if w := f.doBody(t, http.MethodPost, testURL, f.member, body); w.Code != http.StatusForbidden {
		t.Fatalf("member test = %d, want 403", w.Code)
	}
	if server.Connections() != before {
		t.Fatal("the denied test contacted Git")
	}
	if w := f.doBody(t, http.MethodPost, testURL, f.manager, body); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"ok"`) {
		t.Fatalf("test after adding the public key = %d %s", w.Code, w.Body.String())
	}
	newHost := gitfixture.NewSSH(t)
	fields := strings.Fields(newHost.KnownHosts())
	replacement := strings.Fields(server.KnownHosts())[0] + " " + strings.Join(fields[1:], " ")
	if err := f.h.db.Model(&models.VCSConnectionGitRemote{}).Where("vcs_connection_id = ?", created.Data.ID).
		Update("known_hosts", replacement).Error; err != nil {
		t.Fatal(err)
	}
	if w := f.doBody(t, http.MethodPost, testURL, f.manager, body); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"error-class":"host_key"`) {
		t.Fatalf("test with a different host key = %d %s", w.Code, w.Body.String())
	}
	if err := f.h.db.Model(&models.VCSConnectionGitRemote{}).Where("vcs_connection_id = ?", created.Data.ID).
		Update("known_hosts", server.KnownHosts()).Error; err != nil {
		t.Fatal(err)
	}
	byID := "/api/v2/vcs-connections/" + created.Data.ID
	staged := f.doBody(t, http.MethodPatch, byID, f.manager, gitDocument(t, "vcs-connections", map[string]any{"generate-key": true}))
	var pending struct {
		Data struct {
			Attributes struct {
				Key string `json:"pending-public-key"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(staged.Body.Bytes(), &pending); staged.Code != http.StatusOK || err != nil ||
		pending.Data.Attributes.Key == "" || pending.Data.Attributes.Key == created.Data.Attributes.PublicKey {
		t.Fatalf("stage status %d, want a new pending public key", staged.Code)
	}
	activate := byID + "/actions/activate-key"
	if w := f.doBody(t, http.MethodPost, activate, f.manager, body); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"error-class":"auth"`) {
		t.Fatalf("activating an unauthorized key = %d %s", w.Code, w.Body.String())
	}
	if w := f.doBody(t, http.MethodPost, testURL, f.manager, body); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"ok"`) {
		t.Fatalf("testing the active key after a refused activation = %d %s", w.Code, w.Body.String())
	}
	server.Authorize(pending.Data.Attributes.Key)
	if w := f.doBody(t, http.MethodPost, activate, f.manager, body); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"ok"`) {
		t.Fatalf("activating an authorized key = %d %s", w.Code, w.Body.String())
	}
	if w := f.doBody(t, http.MethodPost, testURL, f.manager, body); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"ok"`) {
		t.Fatalf("testing the new active key = %d %s", w.Code, w.Body.String())
	}
}

func TestGenericGitRedirectReceivesNoCredential(t *testing.T) {
	t.Setenv("STACKWEAVER_VCS_PRIVATE_HOSTS", "127.0.0.1")
	source, destination := gitfixture.NewHTTPS(t), gitfixture.NewHTTPS(t)
	const secret = "redirect-test-credential"
	source.Before(func(w http.ResponseWriter, r *http.Request) bool {
		http.Redirect(w, r, destination.Address+r.URL.RequestURI(), http.StatusTemporaryRedirect)
		return true
	})
	f := genericGitRouter(t)
	path := vcsInstallPath(f.org.Name, "/vcs-connections")
	w := f.doBody(t, http.MethodPost, path, f.manager, gitDocument(t, "vcs-connections", map[string]any{
		"provider": "git", "account_name": "Redirect", "auth-method": "token",
		"url": source.Address, "ca-certificate": source.CA, "token": secret, "test-repository": "infra.git",
	}))
	if w.Code != http.StatusUnprocessableEntity || strings.Contains(w.Body.String(), secret) ||
		len(source.Requests()) == 0 || len(destination.Requests()) != 0 || f.connections(t) != 0 {
		t.Fatalf("redirect was accepted or reached the destination, status %d", w.Code)
	}
}

func TestGenericGitCredentialReplacement(t *testing.T) {
	t.Setenv("STACKWEAVER_VCS_PRIVATE_HOSTS", "127.0.0.1")
	server := gitfixture.NewHTTPS(t)
	gitfixture.NewRepo(t, server.Root, "infra.git").Commit(nil)
	const active = "initial-git-test-credential"
	const next = "replacement-git-test-credential"
	server.Protect("git", active)
	f := genericGitRouter(t)
	path := vcsInstallPath(f.org.Name, "/vcs-connections")
	create := f.doBody(t, http.MethodPost, path, f.manager, gitDocument(t, "vcs-connections", map[string]any{
		"provider": "git", "account_name": "HTTPS", "auth-method": "token",
		"url": server.Address, "ca-certificate": server.CA, "token": active, "test-repository": "infra.git",
	}))
	if create.Code != http.StatusCreated {
		t.Fatalf("creating HTTPS connection: status %d", create.Code)
	}
	var conn models.VCSConnection
	if err := f.h.db.Where("organization_id = ? AND account_name = ?", f.org.ID, "HTTPS").Take(&conn).Error; err != nil {
		t.Fatal(err)
	}
	byID := "/api/v2/vcs-connections/" + conn.ID.String()
	patch := func(value string) *httptest.ResponseRecorder {
		t.Helper()
		return f.doBody(t, http.MethodPatch, byID, f.manager, gitDocument(t, "vcs-connections", map[string]any{
			"token": value, "test-repository": "infra.git",
		}))
	}
	if w := patch(next); w.Code != http.StatusUnprocessableEntity || strings.Contains(w.Body.String(), next) {
		t.Fatalf("replacement with refused token = %d, want 422 without credential", w.Code)
	}
	test := gitDocument(t, "vcs-connection-tests", map[string]any{"repository": "infra.git"})
	if w := f.doBody(t, http.MethodPost, byID+"/actions/test", f.manager, test); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"ok"`) {
		t.Fatalf("testing original credential after refusal: %d %s", w.Code, w.Body.String())
	}
	server.Protect("git", next)
	if w := patch(next); w.Code != http.StatusOK || strings.Contains(w.Body.String(), next) {
		t.Fatalf("replacement with working token = %d, want 200 without credential", w.Code)
	}
	if w := f.doBody(t, http.MethodPost, byID+"/actions/test", f.manager, test); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"ok"`) {
		t.Fatalf("testing new credential after replacement: %d %s", w.Code, w.Body.String())
	}
	server.Protect("", "")
	arrived := make(chan struct{}, 2)
	release := make(chan struct{})
	server.Before(func(_ http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/info/refs") {
			arrived <- struct{}{}
			<-release
		}
		return false
	})
	results := make(chan int, 2)
	for _, token := range []string{"concurrent-test-credential-one", "concurrent-test-credential-two"} {
		go func() { results <- patch(token).Code }()
	}
	timeout := time.NewTimer(5 * time.Second)
	defer timeout.Stop()
	for range 2 {
		select {
		case <-arrived:
		case <-timeout.C:
			close(release)
			t.Fatal("both requests did not reach the probe")
		}
	}
	close(release)
	first, second := <-results, <-results
	if !((first == http.StatusOK && second == http.StatusConflict) || (second == http.StatusOK && first == http.StatusConflict)) {
		t.Fatalf("concurrent status codes = %d and %d, want 200 and 409", first, second)
	}
}

func TestGenericGitProbeAdmissionDoesNotBlockAnotherOrganization(t *testing.T) {
	t.Setenv("STACKWEAVER_VCS_PRIVATE_HOSTS", "127.0.0.1")
	slow, fast := gitfixture.NewHTTPS(t), gitfixture.NewHTTPS(t)
	gitfixture.NewRepo(t, fast.Root, "infra.git").Commit(nil)
	f := genericGitRouter(t)
	path := vcsInstallPath(f.org.Name, "/vcs-connections")
	otherPath := vcsInstallPath(f.otherOrg.Name, "/vcs-connections")

	arrived := make(chan struct{}, 4)
	release := make(chan struct{})
	slow.Before(func(w http.ResponseWriter, _ *http.Request) bool {
		arrived <- struct{}{}
		<-release
		w.WriteHeader(http.StatusBadGateway)
		return true
	})
	create := func(path, key, name string, server *gitfixture.HTTPS) *httptest.ResponseRecorder {
		return f.doBody(t, http.MethodPost, path, key, gitDocument(t, "vcs-connections", map[string]any{
			"provider": "git", "account_name": name, "auth-method": "none",
			"url": server.Address, "ca-certificate": server.CA, "test-repository": "infra.git",
		}))
	}
	results := make(chan int, 4)
	for range 4 {
		name := uuid.NewString()
		go func() { results <- create(path, f.manager, name, slow).Code }()
	}
	defer func() {
		close(release)
		for range 4 {
			if code := <-results; code != http.StatusUnprocessableEntity {
				t.Errorf("held request returned %d, want 422", code)
			}
		}
	}()
	timeout := time.NewTimer(5 * time.Second)
	defer timeout.Stop()
	for range 4 {
		select {
		case <-arrived:
		case <-timeout.C:
			t.Fatal("the slow requests did not reach the server")
		}
	}
	over := create(path, f.manager, "over-limit", fast)
	if over.Code != http.StatusTooManyRequests || over.Header().Get("Retry-After") == "" || len(fast.Requests()) != 0 {
		t.Fatalf("the fifth probe returned %d, want 429 before contact", over.Code)
	}
	if w := create(otherPath, f.otherManager, "allowed", fast); w.Code != http.StatusCreated {
		t.Fatalf("the second organization's probe returned %d, want 201", w.Code)
	}
}

func TestGenericGitPastedSSHKeyKeepsCredentialsOutOfPublicOutput(t *testing.T) {
	t.Setenv("STACKWEAVER_VCS_PRIVATE_HOSTS", "127.0.0.1")
	server := gitfixture.NewSSH(t)
	gitfixture.NewRepo(t, server.Root, "infra.git").Commit(nil)
	f := genericGitRouter(t)

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const passphrase = "test-passphrase-for-encrypted-deploy-key"
	block, err := ssh.MarshalPrivateKeyWithPassphrase(private, "fixture", []byte(passphrase))
	if err != nil {
		t.Fatal(err)
	}
	authorized, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	server.Authorize(string(ssh.MarshalAuthorizedKey(authorized)))
	body := gitDocument(t, "vcs-connections", map[string]any{
		"provider": "git", "account_name": "Pasted SSH key", "auth-method": "ssh_key",
		"url": server.Address, "known-hosts": server.KnownHosts(), "test-repository": "infra.git",
		"private-key": string(pem.EncodeToMemory(block)), "passphrase": passphrase,
	})
	path := vcsInstallPath(f.org.Name, "/vcs-connections")
	var response *httptest.ResponseRecorder
	log := captureLog(t, func() {
		response = f.doBody(t, http.MethodPost, path, f.manager, body)
	})
	if response.Code != http.StatusCreated {
		t.Fatalf("creating with protected SSH key: status %d", response.Code)
	}
	var events []models.AuditLog
	if err := f.h.db.Where("organization_id = ? AND resource_type = ?", f.org.ID, "vcs_connection").Find(&events).Error; err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(events)
	if err != nil || len(events) != 1 {
		t.Fatalf("reading the SSH connection audit event: %v, got %d events", err, len(events))
	}
	for _, output := range []string{response.Body.String(), log, string(encoded)} {
		if strings.Contains(output, passphrase) || strings.Contains(output, block.Type) {
			t.Fatal("the SSH credential appeared in public output")
		}
	}
	var stored models.VCSConnectionGitRemote
	if err := f.h.db.Where("organization_id = ?", f.org.ID).Take(&stored).Error; err != nil {
		t.Fatal(err)
	}
	if stored.Secret == "" || strings.Contains(stored.Secret, passphrase) || strings.Contains(stored.Secret, block.Type) {
		t.Fatal("the stored SSH credential was empty or exposed plaintext")
	}
	test := f.doBody(t, http.MethodPost, "/api/v2/vcs-connections/"+stored.VCSConnectionID.String()+"/actions/test",
		f.manager, gitDocument(t, "vcs-connection-tests", map[string]any{"repository": "infra.git"}))
	if test.Code != http.StatusOK || !strings.Contains(test.Body.String(), `"status":"ok"`) {
		t.Fatalf("testing the saved SSH key without the passphrase: status %d", test.Code)
	}
}

func TestGenericGitModuleCreationSharesProbeAdmission(t *testing.T) {
	t.Setenv("STACKWEAVER_VCS_PRIVATE_HOSTS", "127.0.0.1")
	slow, fast := gitfixture.NewHTTPS(t), gitfixture.NewHTTPS(t)
	const repo = "infra.git"
	gitfixture.NewRepo(t, slow.Root, repo).Commit(nil)
	gitfixture.NewRepo(t, fast.Root, repo).Commit(nil)
	f := genericGitRouter(t)
	connect := func(org, key, name string, server *gitfixture.HTTPS) uuid.UUID {
		t.Helper()
		w := f.doBody(t, http.MethodPost, vcsInstallPath(org, "/vcs-connections"), key, gitDocument(t, "vcs-connections", map[string]any{
			"provider": "git", "account_name": name, "auth-method": "none",
			"url": server.Address, "ca-certificate": server.CA, "test-repository": repo,
		}))
		var response struct{ Data struct{ ID uuid.UUID } }
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || w.Code != http.StatusCreated {
			t.Fatalf("creating the connection: %d %s", w.Code, w.Body.String())
		}
		return response.Data.ID
	}
	slowID := connect(f.org.Name, f.manager, "Slow", slow)
	fastID := connect(f.org.Name, f.manager, "Fast", fast)
	otherID := connect(f.otherOrg.Name, f.otherManager, "Other", fast)
	create := func(org, key, name string, id uuid.UUID) *httptest.ResponseRecorder {
		return f.doBody(t, http.MethodPost, vcsInstallPath(org, "/registry/modules"), key, gitDocument(t, "registry-modules", map[string]any{
			"name": name, "provider": "aws", "vcs_connection_id": id, "vcs_repository": repo,
		}))
	}
	arrived := make(chan struct{}, 4)
	release := make(chan struct{})
	slow.Before(func(w http.ResponseWriter, r *http.Request) bool {
		select {
		case arrived <- struct{}{}:
		case <-r.Context().Done():
			return true
		}
		select {
		case <-release:
			w.WriteHeader(http.StatusBadGateway)
		case <-r.Context().Done():
		}
		return true
	})
	results := make(chan int, 4)
	for _, name := range []string{"first", "second", "third", "fourth"} {
		go func() { results <- create(f.org.Name, f.manager, name, slowID).Code }()
	}
	defer func() {
		close(release)
		for range 4 {
			if code := <-results; code != http.StatusUnprocessableEntity {
				t.Errorf("held module request returned %d, want 422", code)
			}
		}
	}()
	timeout := time.NewTimer(5 * time.Second)
	defer timeout.Stop()
	for range 4 {
		select {
		case <-arrived:
		case <-timeout.C:
			t.Fatal("four module creates did not reach the server")
		}
	}
	fastRequests := len(fast.Requests())
	over := create(f.org.Name, f.manager, "fifth", fastID)
	if over.Code != http.StatusTooManyRequests || over.Header().Get("Retry-After") == "" || len(fast.Requests()) != fastRequests {
		t.Errorf("fifth module create returned %d after %d remote requests, want 429 before contact", over.Code, len(fast.Requests())-fastRequests)
	}
	probe := f.doBody(t, http.MethodPost, "/api/v2/vcs-connections/"+fastID.String()+"/actions/test",
		f.manager, gitDocument(t, "vcs-connection-tests", map[string]any{"repository": repo}))
	if probe.Code != http.StatusTooManyRequests || probe.Header().Get("Retry-After") == "" {
		t.Errorf("connection probe during four creates returned %d, want 429", probe.Code)
	}
	if w := create(f.otherOrg.Name, f.otherManager, "allowed", otherID); w.Code != http.StatusCreated {
		t.Fatalf("second organization's module create returned %d, want 201", w.Code)
	}
}

func TestGenericGitModuleCreationSeedsTagsAndQueuesGreatest(t *testing.T) {
	t.Setenv("STACKWEAVER_VCS_PRIVATE_HOSTS", "127.0.0.1")
	server := gitfixture.NewHTTPS(t)
	const repositoryPath = "team/infra/network.git"
	repo := gitfixture.NewRepo(t, server.Root, repositoryPath)
	greatest := repo.Commit(nil)
	repo.Git("tag", "-a", "v1.10.0", "-m", "release")
	repo.Commit(nil)
	for _, name := range []string{"v1.9.0", "v1.2.0", "v1.11.0-rc.1", "v1.3.0", "1.3.0"} {
		repo.Git("tag", name)
	}
	repo.Git("push", "origin", "--tags")
	f := genericGitRouter(t)
	if err := f.h.db.Create(models.NewHostedPool(f.org.ID)).Error; err != nil {
		t.Fatal(err)
	}
	connection := f.doBody(t, http.MethodPost, vcsInstallPath(f.org.Name, "/vcs-connections"), f.manager, gitDocument(t, "vcs-connections", map[string]any{
		"provider": "git", "account_name": "Infrastructure", "auth-method": "none",
		"url": server.Address, "ca-certificate": server.CA, "test-repository": repositoryPath,
	}))
	var response struct{ Data struct{ ID uuid.UUID } }
	if err := json.Unmarshal(connection.Body.Bytes(), &response); err != nil || connection.Code != http.StatusCreated {
		t.Fatalf("creating the connection: %d %s", connection.Code, connection.Body.String())
	}
	path := vcsInstallPath(f.org.Name, "/registry/modules")
	w := f.doBody(t, http.MethodPost, path, f.manager, gitDocument(t, "registry-modules", map[string]any{
		"name": "network", "provider": "aws", "vcs_connection_id": response.Data.ID, "vcs_repository": repositoryPath,
	}))
	if w.Code != http.StatusCreated {
		t.Fatalf("creating the module: %d %s", w.Code, w.Body.String())
	}
	var target models.VCSPollTarget
	if err := f.h.db.Take(&target, "vcs_connection_id = ? AND repository = ?", response.Data.ID, repositoryPath).Error; err != nil {
		t.Fatalf("module creation did not seed the poll target: %v", err)
	}
	if len(target.KnownTags) != 6 || !target.PollTags {
		t.Fatalf("tag baseline = %v, poll tags = %t", target.KnownTags, target.PollTags)
	}
	var items []struct{ RequestedRef, RequestedCommit string }
	if err := f.h.db.Table("work_items").Where("organization_id = ? AND kind = ?", f.org.ID, models.WorkItemModuleTagSnapshot).Find(&items).Error; err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].RequestedRef != "v1.10.0" || items[0].RequestedCommit != greatest {
		t.Fatalf("queued %v, want the annotated tag v1.10.0 at %s", items, greatest)
	}

	// This tag arrives before the poller has seen the repository. Both spellings name one
	// version. Move the winning tag after observing it, with a branch at the new revision.
	beforePoll := repo.Commit(nil)
	repo.Git("tag", "-a", "1.11.0", "-m", "release")
	repo.Git("tag", "v1.11.0")
	repo.Git("push", "origin", "--tags")
	db := f.h.db
	ctx := t.Context()
	health := repository.NewVCSConnectionHealthRepository(db)
	providers := vcs.NewProviderRegistry(nil, nil, nil, nil)
	if err := providers.ConfigureGit(repository.NewGitRemoteRepository(db, nil), vcs.NewObserver(health.RecordCall)); err != nil {
		t.Fatal(err)
	}
	d := &vcsdispatch.Dispatcher{
		Connections: repository.NewVCSConnectionRepository(db), Modules: repository.NewModuleRepository(db),
		ModuleVersions: repository.NewModuleVersionRepository(db), WorkItems: coreansible.NewWorkItemService(db, nil),
		Polls: repository.NewVCSPollRepository(db), Providers: providers,
	}
	if err := vcspoll.New(d, health, vcspoll.Settings{Enabled: true, Interval: time.Minute}).Tick(ctx); err != nil {
		t.Fatal(err)
	}
	repo.Commit(nil)
	repo.Git("tag", "-f", "1.11.0")
	repo.Git("branch", "1.11.0")
	repo.Git("push", "--force", "origin", "refs/tags/1.11.0", "refs/heads/1.11.0")
	items = nil
	if err := db.Table("work_items").Where("organization_id = ? AND kind = ?", f.org.ID, models.WorkItemModuleTagSnapshot).
		Order("created_at").Find(&items).Error; err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 || items[1].RequestedRef != "1.11.0" || items[1].RequestedCommit != beforePoll {
		t.Fatalf("queued %v, want one capture of 1.11.0 at %s from the first poll", items, beforePoll)
	}
}

func TestGenericGitComparisonReadsRespectOrganization(t *testing.T) {
	f := genericGitRouter(t)
	db := f.h.db
	now := time.Now()
	conn := models.VCSConnection{OrganizationID: f.org.ID, Provider: models.VCSProviderGit, AccountName: "Comparison fixture"}
	if err := db.Create(&conn).Error; err != nil {
		t.Fatal(err)
	}
	project := models.Project{OrganizationID: f.org.ID, Name: "comparison-fixture"}
	if err := db.Create(&project).Error; err != nil {
		t.Fatal(err)
	}
	ws := models.Workspace{
		ProjectID: project.ID, Name: "comparison-fixture", VCSConnectionID: &conn.ID,
		VCSRepository: "private/group/repo.git", VCSBranch: "main",
	}
	if err := db.Create(&ws).Error; err != nil {
		t.Fatal(err)
	}
	target := models.VCSPollTarget{OrganizationID: f.org.ID, VCSConnectionID: conn.ID, Repository: "private/group/repo.git", NextPollAt: now}
	if err := db.Create(&target).Error; err != nil {
		t.Fatal(err)
	}
	cp := models.VCSRefCheckpoint{TargetID: target.ID, Branch: "main", Commit: strings.Repeat("a", 40), Dispatched: true}
	if err := db.Create(&cp).Error; err != nil {
		t.Fatal(err)
	}
	row := models.VCSComparison{
		OrganizationID: f.org.ID, CheckpointID: cp.ID, BaseCommit: strings.Repeat("a", 40), HeadCommit: strings.Repeat("b", 40),
		Status: models.VCSComparisonDecided, Result: models.VCSComparisonUnknown, Reason: "busy", RequestedAt: now, DecidedAt: &now,
	}
	if err := db.Create(&row).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&models.VCSComparisonEffect{ComparisonID: row.ID, ResourceType: "workspace", ResourceID: ws.ID}).Error; err != nil {
		t.Fatal(err)
	}
	event := models.WebhookEvent{
		OrganizationID: &f.org.ID, Repository: target.Repository, Branch: cp.Branch,
		EventType: "push", Source: models.VCSChangeSourcePoll, Provider: "git", Status: "ignored", DeliveredAt: now,
		Payload: `{"result":"unknown","reason":"busy","counts":{"ineligible":1}}`,
	}
	if err := db.Create(&event).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Delete(&event) })
	for path, marker := range map[string]string{
		"/api/v2/vcs-connections/" + conn.ID.String() + "/poll-states": `"comparison-owed":1`,
		vcsInstallPath(f.org.Name, "/webhook-events"):                  `"ineligible":1`,
	} {
		if got := f.doBody(t, http.MethodGet, path, f.manager, ""); got.Code != 200 ||
			!strings.Contains(got.Body.String(), marker) || !strings.Contains(got.Body.String(), `"comparison-reason":"busy"`) {
			t.Fatalf("reading comparison data at %s: %d %s", path, got.Code, got.Body.String())
		}
		if got := f.doBody(t, http.MethodGet, path, f.otherManager, ""); got.Code != 404 ||
			strings.Contains(got.Body.String(), target.Repository) || strings.Contains(got.Body.String(), "busy") {
			t.Fatalf("reading comparison data from another organization: %d %s", got.Code, got.Body.String())
		}
	}
}
