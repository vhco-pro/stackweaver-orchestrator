// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestOrganizationInvitationConcurrency(t *testing.T) {
	t.Setenv("STORAGE_BACKEND", "disabled")
	f := newVerifyFixture(t)
	repo := repository.NewOrganizationRepository(f.db)
	sessions := auth.NewSessions(repository.NewBrowserSessionRepository(f.db), auth.DefaultSessionLimits, time.Now)
	var teamA, teamB models.Team
	if err := f.db.Take(&teamA, "organization_id = ? AND name = ?", f.orgA.ID, "developers").Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Take(&teamB, "organization_id = ? AND name = ?", f.orgB.ID, models.TeamNameOwners).Error; err != nil {
		t.Fatal(err)
	}
	create := func(t *testing.T, row any) {
		t.Helper()
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("creating %T: %v", row, err)
		}
	}
	count := func(t *testing.T, model any, where string, args ...any) int64 {
		t.Helper()
		var count int64
		if err := f.db.Model(model).Where(where, args...).Count(&count).Error; err != nil {
			t.Fatal(err)
		}
		return count
	}

	t.Run("duplicate invites", func(t *testing.T) {
		for round := range 20 {
			t.Run(fmt.Sprint(round), func(t *testing.T) {
				email := uuid.NewString() + "@test.local"
				payload, err := json.Marshal(document("organization-memberships", map[string]any{"email": email}))
				if err != nil {
					t.Fatal(err)
				}
				request := func() *http.Request {
					req := httptest.NewRequestWithContext(t.Context(), http.MethodPost,
						"/api/v2/organizations/"+f.orgA.Name+"/organization-memberships", bytes.NewReader(payload))
					req.Header.Set("Content-Type", "application/vnd.api+json")
					req.Header.Set("Authorization", "Bearer "+f.tokens["owner-user"])
					return req
				}
				a, b := overlapInvitationRequests(f.router, request(), request())
				statuses := []int{a.Code, b.Code}
				slices.Sort(statuses)
				if !slices.Equal(statuses, []int{http.StatusCreated, http.StatusConflict}) {
					t.Fatalf("statuses = %v, want 201 and 409: %s / %s", statuses, a.Body, b.Body)
				}
				var users []models.User
				if err := f.db.Find(&users, "email = ?", email).Error; err != nil {
					t.Fatal(err)
				}
				if len(users) != 1 || !strings.HasPrefix(users[0].ZitadelSubject, "invited-") ||
					count(t, &models.OrganizationMember{}, "user_id = ? AND organization_id = ?", users[0].ID, f.orgA.ID) != 1 ||
					count(t, &models.TeamMember{}, "user_id = ?", users[0].ID) != 0 {
					t.Fatal("duplicate invitation left unexpected placeholders, memberships or team assignments")
				}
			})
		}
	})

	for _, operation := range []string{"accept", "decline", "withdraw", "assign", "remove assignment", "shared placeholder"} {
		t.Run(operation, func(t *testing.T) {
			for round := range 20 {
				t.Run(fmt.Sprint(round), func(t *testing.T) {
					nonce := uuid.NewString()
					account := models.User{ZitadelSubject: nonce, Email: nonce + "@test.local"}
					create(t, &account)
					teams := []uuid.UUID{teamA.ID}
					if operation == "assign" {
						teams = nil
					}
					member, err := repo.CreateInvitation(t.Context(), f.orgA.ID, account.Email, teams)
					if err != nil {
						t.Fatal(err)
					}
					placeholder := member.UserID
					raw, _, err := sessions.Start(&models.BrowserSession{UserID: account.ID, ZitadelSubject: account.ZitadelSubject, ZitadelSID: nonce, Email: account.Email})
					if err != nil {
						t.Fatal(err)
					}
					action := func(id uuid.UUID, verb string) string {
						return accountInvitationsPath + "/" + id.String() + "/actions/" + verb
					}
					request := func(method, path, token string, payload []byte) *http.Request {
						req := httptest.NewRequestWithContext(t.Context(), method, path, bytes.NewReader(payload))
						req.Header.Set("Content-Type", "application/vnd.api+json")
						if token == "" {
							browserHeaders(req)
							req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: raw})
						} else {
							req.Header.Set("Authorization", "Bearer "+token)
						}
						return req
					}
					accept := request(http.MethodPost, action(member.ID, "accept"), "", nil)
					var other *http.Request
					var shared models.OrganizationMember
					switch operation {
					case "accept", "decline":
						other = request(http.MethodPost, action(member.ID, operation), "", nil)
					case "withdraw":
						other = request(http.MethodDelete, "/api/v2/organization-memberships/"+member.ID.String(), f.tokens["owner-user"], nil)
					case "assign", "remove assignment":
						payload, err := json.Marshal(map[string]any{"data": []map[string]string{{"type": "organization-memberships", "id": member.ID.String()}}})
						if err != nil {
							t.Fatal(err)
						}
						method := http.MethodPost
						if operation == "remove assignment" {
							method = http.MethodDelete
						}
						other = request(method, "/api/v2/teams/"+teamA.ID.String()+"/relationships/organization-memberships", f.tokens["owner-user"], payload)
					case "shared placeholder":
						shared = models.OrganizationMember{OrganizationID: f.orgB.ID, UserID: placeholder}
						create(t, &shared)
						create(t, &models.TeamMember{TeamID: teamB.ID, UserID: placeholder})
						other = request(http.MethodPost, action(shared.ID, "accept"), "", nil)
					}
					a, b := overlapInvitationRequests(f.router, accept, other)
					type outcome struct {
						acceptStatus, otherStatus int
						memberships, assignments  int64
					}
					var expected []outcome
					switch operation {
					case "accept":
						expected = []outcome{{200, 404, 1, 1}, {404, 200, 1, 1}}
					case "decline":
						expected = []outcome{{200, 404, 1, 1}, {404, 204, 0, 0}}
					case "withdraw":
						expected = []outcome{{200, 204, 0, 0}, {404, 204, 0, 0}}
					case "assign":
						expected = []outcome{{200, 204, 1, 1}}
					case "remove assignment":
						expected = []outcome{{200, 204, 1, 0}}
					case "shared placeholder":
						expected = []outcome{{200, 200, 2, 2}}
					}
					var memberships int64
					for _, id := range []uuid.UUID{member.ID, shared.ID} {
						memberships += count(t, &models.OrganizationMember{}, "id = ? AND user_id = ?", id, account.ID)
					}
					assignments := count(t, &models.TeamMember{}, "team_id IN ? AND user_id = ?", []uuid.UUID{teamA.ID, teamB.ID}, account.ID)
					got := outcome{a.Code, b.Code, memberships, assignments}
					if !slices.Contains(expected, got) {
						t.Fatalf("outcome = %+v, want one of %+v: %s / %s", got, expected, a.Body, b.Body)
					}
					if count(t, &models.User{}, "id = ?", placeholder) != 0 ||
						count(t, &models.OrganizationMember{}, "user_id = ?", placeholder) != 0 ||
						count(t, &models.TeamMember{}, "user_id = ?", placeholder) != 0 {
						t.Fatal("placeholder or its assignments survived")
					}
					if total := count(t, &models.OrganizationMember{}, "user_id = ?", account.ID); total != memberships {
						t.Fatalf("account has %d memberships, expected %d with the original IDs", total, memberships)
					}
				})
			}
		})
	}
}

func overlapInvitationRequests(router http.Handler, a, b *http.Request) (*httptest.ResponseRecorder, *httptest.ResponseRecorder) {
	start := make(chan struct{})
	run := func(req *http.Request) <-chan *httptest.ResponseRecorder {
		result := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			<-start
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			result <- rec
		}()
		return result
	}
	first, second := run(a), run(b)
	close(start)
	return <-first, <-second
}
