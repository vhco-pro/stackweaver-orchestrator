// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/registry"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func TestVCSConnectionNarrowingRace(t *testing.T) {
	github := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, ok := strings.CutPrefix(r.URL.Path, "/repos/")
		if !ok || !strings.HasSuffix(name, "/infra") || r.Method != http.MethodGet ||
			r.Header.Get("Authorization") != "Bearer "+goldenGitHubToken {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id":42,"full_name":%q,"default_branch":"main"}`, name)
	}))
	t.Cleanup(github.Close)
	manager := &vcs.GitHubAppManager{}
	manager.SetEndpoints(github.URL, github.URL)
	f := setupVCSInstallAuthzWithGitHub(t, manager)
	db := f.h.db
	if err := db.Model(&models.Team{}).Where("organization_id = ? AND name = ?", f.org.ID, "vcs-admins").Update("name", "owners").Error; err != nil {
		t.Fatal(err)
	}
	project := models.Project{OrganizationID: f.org.ID, Name: "reference-races"}
	if err := db.Create(&project).Error; err != nil {
		t.Fatal(err)
	}
	org := "/api/v2/organizations/" + f.org.Name
	repo := repository.NewVCSConnectionRepository(db)
	publisher := registry.NewModulePublisher(repository.NewModuleRepository(db), repository.NewModuleVersionRepository(db), repository.NewOrganizationRepository(db), repo, nil)
	type result struct {
		status int
		detail string
	}
	for i, kind := range []string{"workspace", "playbook import", "module", "Git credential grant"} {
		for _, referenceFirst := range []bool{true, false} {
			order := "narrow first"
			if referenceFirst {
				order = "reference first"
			}
			t.Run(kind+"/"+order, func(t *testing.T) {
				name := fmt.Sprintf("race-%d-%t", i, referenceFirst)
				conn := models.VCSConnection{OrganizationID: f.org.ID, Provider: models.VCSProviderGitHub, AccountName: name, InstallationID: uuid.NewString()}
				repositoryName := name + "/infra"
				if kind == "workspace" || kind == "playbook import" {
					conn.InstallationID, conn.AccessToken = "", goldenGitHubToken
				}
				if err := db.Create(&conn).Error; err != nil {
					t.Fatal(err)
				}
				cred := models.GitCredential{OrganizationID: f.org.ID, Name: name, Kind: models.GitCredentialKindGitHubApp, VCSConnectionID: &conn.ID}
				if kind == "Git credential grant" {
					if err := db.Create(&cred).Error; err != nil {
						t.Fatal(err)
					}
				}
				request := func(method, path, body string) result {
					rec := f.doBody(t, method, path, f.manager, body)
					return result{rec.Code, rec.Body.String()}
				}
				narrow := func() result {
					return request(http.MethodPatch, "/api/v2/vcs-connections/"+conn.ID.String(), `{"data":{"type":"vcs-connections","attributes":{"organization-scoped":false}}}`)
				}
				reference := func() result {
					switch kind {
					case "workspace":
						return request(http.MethodPost, org+"/workspaces", fmt.Sprintf(`{"data":{"type":"workspaces","attributes":{"name":%q,"vcs-connection-id":%q,"vcs-repository":%q,"vcs-branch":"main"},"relationships":{"project":{"data":{"type":"projects","id":%q}}}}}`, name, conn.ID, repositoryName, project.ID))
					case "playbook import":
						return request(http.MethodPost, org+"/ansible/playbooks/actions/bulk-import", fmt.Sprintf(`{"data":{"type":"ansible-playbooks","attributes":{"project-id":%q,"vcs-connection-id":%q,"repository":%q,"branch":"main","source-mode":"fresh","playbooks":[{"path":"site.yml","name":%q}]}}}`, project.ID, conn.ID, repositoryName, name))
					case "module":
						_, err := publisher.CreateModule(t.Context(), f.org.ID, name, "test", "", &conn.ID, vcs.RepositoryBinding{ConfiguredName: repositoryName, ID: new("42")}, false, uuid.Nil, nil)
						if errors.Is(err, gorm.ErrRecordNotFound) {
							return result{http.StatusNotFound, "VCS connection not found"}
						}
						if err != nil {
							return result{http.StatusInternalServerError, err.Error()}
						}
						return result{status: http.StatusCreated}
					default:
						return request(http.MethodPost, "/api/v2/git-credentials/"+cred.ID+"/relationships/projects", fmt.Sprintf(`{"data":[{"type":"projects","id":%q}]}`, project.ID))
					}
				}

				firstStrength, secondStrength := "UPDATE", "SHARE"
				first, second := narrow, reference
				if referenceFirst {
					firstStrength, secondStrength = secondStrength, firstStrength
					first, second = second, first
				}
				holding, arriving, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
				closeRelease := sync.OnceFunc(func() { close(release) })
				signalArrival := sync.OnceFunc(func() { close(arriving) })
				signalHeld := sync.OnceFunc(func() { close(holding) })
				locks := func(tx *gorm.DB, strength string) bool {
					lock, ok := tx.Statement.Clauses["FOR"].Expression.(clause.Locking)
					return ok && lock.Strength == strength && tx.Statement.Table == "vcs_connections"
				}
				const before, after = "vcs-race-before", "vcs-race-after"
				query := db.Callback().Query()
				if err := query.Before("gorm:query").Register(before, func(tx *gorm.DB) {
					if locks(tx, secondStrength) {
						signalArrival()
					}
				}); err != nil {
					t.Fatal(err)
				}
				if err := query.After("gorm:query").Register(after, func(tx *gorm.DB) {
					if locks(tx, firstStrength) {
						signalHeld()
						<-release
					}
				}); err != nil {
					t.Fatal(err)
				}
				doneFirst, doneSecond := make(chan result, 1), make(chan result, 1)
				var requests sync.WaitGroup
				defer func() {
					closeRelease()
					requests.Wait()
					_ = query.Remove(before)
					_ = query.Remove(after)
				}()
				requests.Go(func() { doneFirst <- first() })
				select {
				case <-holding:
				case got := <-doneFirst:
					t.Fatalf("first request returned before locking: %+v", got)
				case <-time.After(10 * time.Second):
					t.Fatal("first request did not lock the connection")
				}
				requests.Go(func() { doneSecond <- second() })
				select {
				case <-arriving:
				case got := <-doneSecond:
					t.Fatalf("second request returned before attempting to lock: %+v", got)
				case <-time.After(10 * time.Second):
					t.Fatal("second request did not attempt to lock the connection")
				}
				closeRelease()
				gotFirst, gotSecond := <-doneFirst, <-doneSecond
				narrowed, referenced := gotFirst, gotSecond
				if referenceFirst {
					narrowed, referenced = gotSecond, gotFirst
					if narrowed.status != http.StatusConflict || referenced.status < 200 || referenced.status >= 300 {
						t.Fatalf("want reference accepted and narrowing refused: reference=%+v scope=%+v", referenced, narrowed)
					}
				} else if narrowed.status != http.StatusOK || referenced.status < 400 ||
					!strings.Contains(strings.ToLower(referenced.detail), "vcs connection") {
					t.Fatalf("want narrowing accepted and reference refused: reference=%+v scope=%+v", referenced, narrowed)
				}
				var stored models.VCSConnection
				if err := db.First(&stored, "id = ?", conn.ID).Error; err != nil {
					t.Fatal(err)
				}
				if stored.IsOrganizationScoped() != referenceFirst {
					t.Fatalf("stored organization scope = %v", stored.IsOrganizationScoped())
				}
			})
		}
	}
}
