// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What a change of a notification channel's destination takes.
//
//	go test -tags integration -count=1 ./internal/api/v2/handlers/ansible/ -run 'TestChannelSecret'

//go:build integration

package ansible

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/datatypes"
)

type channelFixture struct {
	*requestContractFixture
	channel models.AnsibleNotificationTemplate
	crypto  *crypto.CryptoService
	router  http.Handler
}

func setupChannel(t *testing.T) *channelFixture {
	t.Helper()
	f := setupRequestContract(t)
	c := &channelFixture{requestContractFixture: f, channel: f.storedChannel(t)}
	var err error
	if c.crypto, err = crypto.NewCryptoService([]byte("0123456789abcdef0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	orgRepo, projectRepo := repository.NewOrganizationRepository(f.db), repository.NewProjectRepository(f.db)
	h := NewNotificationHandler(repository.NewAnsibleNotificationRepository(f.db), nil, nil, orgRepo,
		auth.NewService(repository.NewUserRepository(f.db)), rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(f.db), projectRepo), c.crypto, nil)
	router := storedAsSentRouter()
	router.PATCH("/ansible/notification-templates/:id", h.Update)
	router.POST("/organizations/:name/ansible/notification-templates", h.Create)
	c.router = router
	return c
}

func (c *channelFixture) as(t *testing.T, user uuid.UUID, method, path, body string) (int, string) {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Test-User", user.String())
	rec := httptest.NewRecorder()
	c.router.ServeHTTP(rec, r)
	return rec.Code, rec.Body.String()
}

func (c *channelFixture) store(t *testing.T, kind models.NotificationType, config, secret string) {
	t.Helper()
	encrypted, err := c.crypto.Encrypt(secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.db.Model(&models.AnsibleNotificationTemplate{}).Where("id = ?", c.channel.ID).
		Updates(map[string]any{"type": kind, "config": datatypes.JSON(config), "secret": encrypted}).Error; err != nil {
		t.Fatal(err)
	}
}

func TestChannelSecret_StaysWithItsDestination(t *testing.T) {
	c := setupChannel(t)
	const webhook = `{"url":"https://hooks.example/a","username":"sender","headers":{"X-A":"1"}}`
	const email = `{"host":"smtp.example","username":"sender","from":"a@example.test","to":["b@example.test"],"use_tls":true}`
	const refused, ok = http.StatusUnprocessableEntity, http.StatusOK
	for name, tc := range map[string]struct {
		kind       models.NotificationType
		before     string
		attributes string
		want       int
		secret     string // the stored secret afterwards
	}{
		"another url":                    {models.NotificationTypeWebhook, webhook, `{"config":{"url":"https://other.example/a","username":"sender"}}`, refused, "stored"},
		"another username":               {models.NotificationTypeWebhook, webhook, `{"config":{"url":"https://hooks.example/a","username":"other"}}`, refused, "stored"},
		"no certificate check":           {models.NotificationTypeWebhook, webhook, `{"config":{"url":"https://hooks.example/a","username":"sender","skip_tls_verify":true}}`, refused, "stored"},
		"another host":                   {models.NotificationTypeEmail, email, `{"config":{"host":"other.example","username":"sender","from":"a@example.test","to":["b@example.test"],"use_tls":true}}`, refused, "stored"},
		"no tls":                         {models.NotificationTypeEmail, email, `{"config":{"host":"smtp.example","username":"sender","from":"a@example.test","to":["b@example.test"]}}`, refused, "stored"},
		"another url with a secret":      {models.NotificationTypeWebhook, webhook, `{"config":{"url":"https://other.example/a","username":"sender"},"secret":"sent"}`, ok, "sent"},
		"another url without the secret": {models.NotificationTypeWebhook, webhook, `{"config":{"url":"https://other.example/a"},"secret":""}`, ok, ""},
		"other headers":                  {models.NotificationTypeWebhook, webhook, `{"config":{"url":"https://hooks.example/a","username":"sender","headers":{"X-A":"2"}}}`, ok, "stored"},
		"other recipients, default port": {models.NotificationTypeEmail, email, `{"config":{"host":"smtp.example","port":587,"username":"sender","from":"a@example.test","to":["c@example.test"],"use_tls":true}}`, ok, "stored"},
		"two spellings of a setting":     {models.NotificationTypeWebhook, webhook, `{"config":{"url":"https://hooks.example/a","username":"sender","SKIP_TLS_VERIFY":true,"skip_tls_verify":false}}`, http.StatusBadRequest, "stored"},
		"two spellings with a secret":    {models.NotificationTypeWebhook, webhook, `{"config":{"url":"https://hooks.example/a","username":"sender","SKIP_TLS_VERIFY":true,"skip_tls_verify":false},"secret":"sent"}`, http.StatusBadRequest, "stored"},
		"an unreadable header":           {models.NotificationTypeWebhook, webhook, `{"config":{"url":"https://hooks.example/a","username":"sender","headers":{"X-A":1}}}`, http.StatusBadRequest, "stored"},
		"an unreadable header, a secret": {models.NotificationTypeWebhook, webhook, `{"config":{"url":"https://hooks.example/a","username":"sender","headers":{"X-A":1}},"secret":"sent"}`, http.StatusBadRequest, "stored"},
		"a rename":                       {models.NotificationTypeWebhook, webhook, `{"name":"renamed"}`, ok, "stored"},
	} {
		t.Run(name, func(t *testing.T) {
			c.store(t, tc.kind, tc.before, "stored")
			before := string(c.storedChannel(t).Config)
			code, body := c.as(t, c.owner, http.MethodPatch, "/ansible/notification-templates/"+c.channelID,
				`{"data":{"type":"ansible-notification-templates","attributes":`+tc.attributes+`}}`)
			if code != tc.want {
				t.Fatalf("PATCH = %d, want %d: %s", code, tc.want, body)
			}
			row := c.storedChannel(t)
			if code != http.StatusOK && string(row.Config) != before {
				t.Errorf("a refused change left the config %s, want %s", row.Config, before)
			}
			got := ""
			if row.Secret != "" {
				var err error
				if got, err = c.crypto.Decrypt(row.Secret); err != nil {
					t.Fatal(err)
				}
			}
			if got != tc.secret {
				t.Errorf("the stored secret is %q, want %q", got, tc.secret)
			}
		})
	}
}

// The destination a kept secret goes to is the stored one: a change another writer commits first
// counts, also for a request that names the destination the secret had before.
func TestChannelSecret_DecidedOnTheLockedRow(t *testing.T) {
	c := setupChannel(t)
	const before, other = `{"url":"https://hooks.example/a"}`, `{"url":"https://other.example/a"}`
	c.store(t, models.NotificationTypeWebhook, before, "stored")

	holder := holdRow(t, c.db, "ansible_notification_templates", c.channelID, "config = ?::jsonb", other)
	var code int
	var body string
	done := inBackground(func() {
		code, body = c.as(t, c.owner, http.MethodPatch, "/ansible/notification-templates/"+c.channelID,
			`{"data":{"type":"ansible-notification-templates","attributes":{"config":`+before+`}}}`)
	})
	holder.commitBehind(t, c.db, done)
	if code != http.StatusUnprocessableEntity {
		t.Errorf("PATCH = %d, want 422: %s", code, body)
	}
	if row := c.storedChannel(t); !strings.Contains(string(row.Config), "other.example") {
		t.Errorf("config %s, want the other writer's", row.Config)
	}
}

// A channel is not created with a config its deliveries cannot read.
func TestChannelSecret_CreateRefusesAnUnreadableConfig(t *testing.T) {
	c := setupChannel(t)
	var org models.Organization
	if err := c.db.First(&org, "id = ?", c.storedChannel(t).OrganizationID).Error; err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		config string
		want   int
	}{
		"a header that is no text": {`{"url":"https://hooks.example/a","headers":{"X-A":1}}`, http.StatusBadRequest},
		"two spellings":            {`{"url":"https://hooks.example/a","URL":"https://other.example/a"}`, http.StatusBadRequest},
		"readable":                 {`{"url":"https://hooks.example/a","headers":{"X-A":"1"}}`, http.StatusCreated},
	} {
		t.Run(name, func(t *testing.T) {
			channel := "created-" + uuid.NewString()
			code, body := c.as(t, c.owner, http.MethodPost, "/organizations/"+org.Name+"/ansible/notification-templates",
				`{"data":{"type":"ansible-notification-templates","attributes":{"name":"`+channel+`","notification-type":"webhook","config":`+tc.config+`}}}`)
			if code != tc.want {
				t.Errorf("POST = %d, want %d: %s", code, tc.want, body)
			}
			created := c.db.Where("organization_id = ? AND name = ?", org.ID, channel).Delete(&models.AnsibleNotificationTemplate{})
			if created.Error != nil {
				t.Fatal(created.Error)
			}
			if stored := created.RowsAffected == 1; stored != (tc.want == http.StatusCreated) {
				t.Errorf("stored = %v for a %d", stored, tc.want)
			}
		})
	}
}
