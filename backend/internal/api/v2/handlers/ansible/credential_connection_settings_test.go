// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What a machine credential may store for connecting and escalating, how a write sets, replaces and
// clears it, and what a response shows of it (#1626, D1).
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run 'TestCredential(_|ConnectionSettings|Responses)'

//go:build integration

package ansible

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
	"golang.org/x/crypto/ssh"
)

const connectionSettingsKey = "0123456789abcdef0123456789abcdef"

// connectionSettingsFixture serves the credential routes of an organization that has no credentials
// yet, to its owner and to a member who may only read credentials.
type connectionSettingsFixture struct {
	*credentialDeleteFixture
	router     *gin.Engine
	reader     uuid.UUID
	service    *ansiblesvc.CredentialService
	collection string
}

func setupConnectionSettings(t *testing.T) *connectionSettingsFixture {
	t.Helper()
	f := &connectionSettingsFixture{credentialDeleteFixture: setupCredentialDelete(t)}
	f.collection = "/organizations/creddel-org-" + f.sfx + "/ansible/credentials"

	reader := &models.User{ID: uuid.New(), ZitadelSubject: "credset-read-" + f.sfx, Email: "credset-read-" + f.sfx + "@test.local"}
	team := &models.Team{ID: uuid.New(), OrganizationID: f.org, Name: "credset-readers-" + f.sfx}
	rows := []struct {
		row   any
		model any
		id    uuid.UUID
	}{
		{reader, &models.User{}, reader.ID},
		{team, &models.Team{}, team.ID},
	}
	membership := &models.OrganizationMember{ID: uuid.New(), OrganizationID: f.org, UserID: reader.ID}
	inTeam := &models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: reader.ID}
	access := &models.TeamOrganizationAccess{ID: uuid.New(), TeamID: team.ID, ReadAnsibleCredentials: true}
	rows = append(rows, []struct {
		row   any
		model any
		id    uuid.UUID
	}{
		{membership, &models.OrganizationMember{}, membership.ID},
		{inTeam, &models.TeamMember{}, inTeam.ID},
		{access, &models.TeamOrganizationAccess{}, access.ID},
	}...)
	for _, r := range rows {
		if err := f.db.Create(r.row).Error; err != nil {
			t.Fatalf("seeding %T: %v", r.row, err)
		}
		t.Cleanup(func() { f.db.Delete(r.model, "id = ?", r.id) })
	}
	f.reader = reader.ID
	t.Cleanup(func() { f.db.Delete(&models.AnsibleCredential{}, "organization_id = ?", f.org) })
	// Create makes the organization's default project when a request names none.
	t.Cleanup(func() { f.db.Delete(&models.Project{}, "organization_id = ? AND name = 'default'", f.org) })

	orgRepo, projectRepo := repository.NewOrganizationRepository(f.db), repository.NewProjectRepository(f.db)
	f.service = ansiblesvc.NewCredentialService(repository.NewAnsibleCredentialRepository(f.db), []byte(connectionSettingsKey))
	h := NewCredentialHandler(f.service, orgRepo, projectRepo, auth.NewService(repository.NewUserRepository(f.db)),
		rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(f.db), projectRepo))
	f.router = gin.New()
	f.router.Use(func(c *gin.Context) {
		user := f.owner
		if c.GetHeader("X-Test-Reader") != "" {
			user = f.reader
		}
		c.Set("user_id", user)
		c.Next()
	})
	f.router.GET("/organizations/:name/ansible/credentials", h.List)
	f.router.POST("/organizations/:name/ansible/credentials", h.Create)
	f.router.GET("/ansible/credentials/:id", h.Get)
	f.router.PATCH("/ansible/credentials/:id", h.Update)
	return f
}

type credentialAnswer struct {
	code int
	body string
	id   string
	// attributes are the resource's, undecoded, so that null, empty and absent stay apart.
	attributes map[string]json.RawMessage
	// refused is the attribute a refusal's source names, and detail its text.
	refused, detail string
}

func (f *connectionSettingsFixture) send(t *testing.T, asReader bool, method, path string, attributes map[string]any) credentialAnswer {
	t.Helper()
	body, err := json.Marshal(map[string]any{"data": map[string]any{"type": "ansible-credentials", "attributes": attributes}})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/vnd.api+json")
	if asReader {
		req.Header.Set("X-Test-Reader", "1")
	}
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	answer := credentialAnswer{code: rec.Code, body: rec.Body.String()}
	if method == http.MethodGet && path == f.collection {
		return answer
	}
	var doc struct {
		Data struct {
			ID         string                     `json:"id"`
			Attributes map[string]json.RawMessage `json:"attributes"`
		} `json:"data"`
		Errors []struct {
			Detail string `json:"detail"`
			Source struct {
				Pointer string `json:"pointer"`
			} `json:"source"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("%s %s = %d %s: %v", method, path, rec.Code, rec.Body, err)
	}
	answer.id, answer.attributes = doc.Data.ID, doc.Data.Attributes
	if len(doc.Errors) > 0 {
		answer.refused = strings.TrimPrefix(doc.Errors[0].Source.Pointer, "/data/attributes/")
		answer.detail = doc.Errors[0].Detail
	}
	return answer
}

// create creates a credential of the type and fails the test unless it is created.
func (f *connectionSettingsFixture) create(t *testing.T, credentialType string, attributes map[string]any) credentialAnswer {
	t.Helper()
	answer := f.send(t, false, http.MethodPost, f.collection, f.named(credentialType, attributes))
	if answer.code != http.StatusCreated {
		t.Fatalf("creating a %s credential = %d %s, want 201", credentialType, answer.code, answer.body)
	}
	return answer
}

func (f *connectionSettingsFixture) named(credentialType string, attributes map[string]any) map[string]any {
	all := map[string]any{"name": "credset-" + uuid.NewString()[:12], "credential-type": credentialType}
	for name, value := range attributes {
		all[name] = value
	}
	return all
}

func (f *connectionSettingsFixture) row(t *testing.T, id string) models.AnsibleCredential {
	t.Helper()
	var row models.AnsibleCredential
	if err := f.db.First(&row, "id = ?", id).Error; err != nil {
		t.Fatal(err)
	}
	return row
}

func (f *connectionSettingsFixture) count(t *testing.T) int64 {
	t.Helper()
	var n int64
	if err := f.db.Model(&models.AnsibleCredential{}).Where("organization_id = ?", f.org).Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

// refuses sends a write that must answer 422 naming attribute with detail, and checks that it wrote
// nothing. An empty detail is not compared.
func (f *connectionSettingsFixture) refuses(t *testing.T, method, path string, attributes map[string]any, attribute, detail string) {
	t.Helper()
	rows := f.count(t)
	var before models.AnsibleCredential
	if method == http.MethodPatch {
		before = f.row(t, strings.TrimPrefix(path, "/ansible/credentials/"))
	}
	answer := f.send(t, false, method, path, attributes)
	if answer.code != http.StatusUnprocessableEntity || answer.refused != attribute || (detail != "" && answer.detail != detail) {
		t.Errorf("%s = %d %s, want 422 at %s: %q", method, answer.code, answer.body, attribute, detail)
	}
	if got := f.count(t); got != rows {
		t.Errorf("a refused %s left %d credentials, want %d", method, got, rows)
	}
	if method == http.MethodPatch {
		if after := f.row(t, before.ID.String()); !reflect.DeepEqual(after, before) {
			t.Errorf("a refused PATCH changed the row from %+v to %+v", before, after)
		}
	}
}

// keyPair is a new private key, protected by passphrase unless that is empty, and its public key.
func keyPair(t *testing.T, passphrase string) (string, ssh.PublicKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var block *pem.Block
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(private, "")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(private, "", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	sshPublic, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block)), sshPublic
}

const (
	notAKey         = "This is not a private key Stackweaver can read."
	needsPassphrase = "This private key is protected by a passphrase. Add the passphrase."
	wrongPassphrase = "The passphrase does not open this private key."
	// For a key that is sent without a passphrase to a credential that holds one.
	storedDoesNotOpen = "The credential's stored passphrase does not open this private key. Send the key together with its own passphrase, or with an empty one if it has none."
)

func TestCredential_KeyAndPassphraseWrites(t *testing.T) {
	f := setupConnectionSettings(t)
	const passphrase, second = "correct horse battery", "another phrase"
	protected, protectedPublic := keyPair(t, passphrase)
	plain, plainPublic := keyPair(t, "")
	replacement, replacementPublic := keyPair(t, second)

	// opens checks that the stored key and passphrase fit each other and are the ones expected.
	opens := func(t *testing.T, id string, public ssh.PublicKey, want string) {
		t.Helper()
		stored, err := f.service.GetDecryptedCredential(uuid.MustParse(id))
		if err != nil {
			t.Fatal(err)
		}
		if stored.SSHPassphrase != want {
			t.Errorf("the stored passphrase is %q, want %q", stored.SSHPassphrase, want)
		}
		var signer ssh.Signer
		if want == "" {
			signer, err = ssh.ParsePrivateKey([]byte(stored.SSHPrivateKey))
		} else {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(stored.SSHPrivateKey), []byte(want))
		}
		if err != nil {
			t.Fatalf("the stored pair does not open: %v", err)
		}
		if string(signer.PublicKey().Marshal()) != string(public.Marshal()) {
			t.Error("the stored key is not the one that was sent")
		}
	}

	for _, credentialType := range []string{"ssh", "machine-ssh"} {
		t.Run(credentialType, func(t *testing.T) {
			created := f.create(t, credentialType, map[string]any{"ssh-private-key": protected, "ssh-passphrase": passphrase})
			path := "/ansible/credentials/" + created.id
			opens(t, created.id, protectedPublic, passphrase)

			for _, refusal := range []struct {
				name               string
				attributes         map[string]any
				attribute, message string
				onCreate, onUpdate bool
			}{
				// A refusal names an attribute of the request, so a key sent alone is named itself.
				{"a protected key alone", map[string]any{"ssh-private-key": protected}, "ssh-private-key", needsPassphrase, true, false},
				{"text that is no key", map[string]any{"ssh-private-key": "not a key", "ssh-passphrase": ""}, "ssh-private-key", notAKey, true, true},
				{"a protected key without a passphrase", map[string]any{"ssh-private-key": protected, "ssh-passphrase": ""}, "ssh-passphrase", needsPassphrase, false, true},
				{"a passphrase that does not open the key", map[string]any{"ssh-private-key": protected, "ssh-passphrase": "wrong"}, "ssh-passphrase", wrongPassphrase, true, true},
				{"a passphrase for a key without one", map[string]any{"ssh-private-key": plain, "ssh-passphrase": passphrase}, "ssh-passphrase", wrongPassphrase, true, true},
				{"a passphrase without a key", map[string]any{"ssh-passphrase": passphrase}, "ssh-passphrase", "", true, false},
				// The stored key keeps its place, and the new passphrase does not open it.
				{"a passphrase for the stored key", map[string]any{"ssh-passphrase": "wrong"}, "ssh-passphrase", wrongPassphrase, false, true},
				{"no passphrase for the stored key", map[string]any{"ssh-passphrase": ""}, "ssh-passphrase", needsPassphrase, false, true},
				// The stored passphrase keeps its place, and does not open the new key.
				{"a key the stored passphrase does not open", map[string]any{"ssh-private-key": replacement}, "ssh-private-key", storedDoesNotOpen, false, true},
				{"a key without one, beside the stored passphrase", map[string]any{"ssh-private-key": plain}, "ssh-private-key", storedDoesNotOpen, false, true},
				{"no key, on a credential without a password", map[string]any{"ssh-private-key": "", "ssh-passphrase": ""}, "ssh-private-key", "", false, true},
			} {
				t.Run(refusal.name, func(t *testing.T) {
					if refusal.onCreate {
						f.refuses(t, http.MethodPost, f.collection, f.named(credentialType, refusal.attributes), refusal.attribute, refusal.message)
					}
					if refusal.onUpdate {
						f.refuses(t, http.MethodPatch, path, refusal.attributes, refusal.attribute, refusal.message)
					}
				})
			}

			update := func(attributes map[string]any) {
				t.Helper()
				if answer := f.send(t, false, http.MethodPatch, path, attributes); answer.code != http.StatusOK {
					t.Fatalf("PATCH = %d %s, want 200", answer.code, answer.body)
				}
			}
			update(map[string]any{"description": "the pair is not named"})
			opens(t, created.id, protectedPublic, passphrase)
			update(map[string]any{"ssh-private-key": replacement, "ssh-passphrase": second})
			opens(t, created.id, replacementPublic, second)
			update(map[string]any{"ssh-passphrase": second})
			opens(t, created.id, replacementPublic, second)
			update(map[string]any{"ssh-private-key": plain, "ssh-passphrase": ""})
			opens(t, created.id, plainPublic, "")
			update(map[string]any{"ssh-passphrase": ""})
			opens(t, created.id, plainPublic, "")
		})
	}

	// A row stored before pairs were checked: replacing only the passphrase makes it whole, and only
	// removing it does too. An edit of something else is no reason to refuse it.
	t.Run("a stored pair that does not fit", func(t *testing.T) {
		created := f.create(t, "ssh", map[string]any{"ssh-private-key": protected, "ssh-passphrase": passphrase})
		stale := f.create(t, "ssh", map[string]any{"ssh-private-key": replacement, "ssh-passphrase": second})
		if err := f.db.Exec(`UPDATE ansible_credentials SET ssh_passphrase = (SELECT ssh_passphrase FROM ansible_credentials WHERE id = ?) WHERE id = ?`, stale.id, created.id).Error; err != nil {
			t.Fatal(err)
		}
		path := "/ansible/credentials/" + created.id
		if answer := f.send(t, false, http.MethodPatch, path, map[string]any{"description": "renamed"}); answer.code != http.StatusOK {
			t.Errorf("editing the description = %d %s, want 200", answer.code, answer.body)
		}
		if answer := f.send(t, false, http.MethodPatch, path, map[string]any{"ssh-passphrase": passphrase}); answer.code != http.StatusOK {
			t.Fatalf("replacing the passphrase = %d %s, want 200", answer.code, answer.body)
		}
		opens(t, created.id, protectedPublic, passphrase)

		leftover := f.create(t, "ssh", map[string]any{"ssh-private-key": plain})
		if err := f.db.Exec(`UPDATE ansible_credentials SET ssh_passphrase = (SELECT ssh_passphrase FROM ansible_credentials WHERE id = ?) WHERE id = ?`, stale.id, leftover.id).Error; err != nil {
			t.Fatal(err)
		}
		if answer := f.send(t, false, http.MethodPatch, "/ansible/credentials/"+leftover.id, map[string]any{"ssh-passphrase": ""}); answer.code != http.StatusOK {
			t.Fatalf("removing the passphrase = %d %s, want 200", answer.code, answer.body)
		}
		opens(t, leftover.id, plainPublic, "")
	})

	t.Run("the key goes when a password stays", func(t *testing.T) {
		created := f.create(t, "machine-ssh", map[string]any{"ssh-private-key": protected, "ssh-passphrase": passphrase, "password": "stored"})
		path := "/ansible/credentials/" + created.id
		f.refuses(t, http.MethodPatch, path, map[string]any{"ssh-private-key": ""}, "ssh-private-key", "")
		if answer := f.send(t, false, http.MethodPatch, path, map[string]any{"ssh-private-key": "", "ssh-passphrase": ""}); answer.code != http.StatusOK {
			t.Fatalf("removing the key = %d %s, want 200", answer.code, answer.body)
		}
		if row := f.row(t, created.id); row.SSHPrivateKey != "" || row.SSHPassphrase != "" || row.Password == "" {
			t.Error("the key and its passphrase are still stored, or the password is gone")
		}

		// The password may come with the request that removes the key.
		created = f.create(t, "machine-ssh", map[string]any{"ssh-private-key": plain})
		if answer := f.send(t, false, http.MethodPatch, "/ansible/credentials/"+created.id, map[string]any{"ssh-private-key": "", "password": "new"}); answer.code != http.StatusOK {
			t.Errorf("replacing the key by a password = %d %s, want 200", answer.code, answer.body)
		}
	})

	// A job does not log in with the password of an ssh credential, so the key is all it has.
	t.Run("the key of an ssh credential stays, whatever password it holds", func(t *testing.T) {
		created := f.create(t, "ssh", map[string]any{"ssh-private-key": plain, "password": "stored"})
		path := "/ansible/credentials/" + created.id
		f.refuses(t, http.MethodPatch, path, map[string]any{"ssh-private-key": ""}, "ssh-private-key", "")
		f.refuses(t, http.MethodPatch, path, map[string]any{"ssh-private-key": "", "ssh-passphrase": "", "password": "new"}, "ssh-private-key", "")
	})

	// An unreadable stored half names the half that was sent.
	t.Run("a stored half that cannot be read", func(t *testing.T) {
		created := f.create(t, "ssh", map[string]any{"ssh-private-key": protected, "ssh-passphrase": passphrase})
		path := "/ansible/credentials/" + created.id
		spoil := func(column string) {
			t.Helper()
			if err := f.db.Exec(`UPDATE ansible_credentials SET `+column+` = 'bm90IGEgc2VhbGVkIHZhbHVlIGF0IGFsbCwganVzdCB0ZXh0' WHERE id = ?`, created.id).Error; err != nil {
				t.Fatal(err)
			}
		}
		spoil("ssh_passphrase")
		f.refuses(t, http.MethodPatch, path, map[string]any{"ssh-private-key": protected}, "ssh-private-key", "")
		if answer := f.send(t, false, http.MethodPatch, path, map[string]any{"ssh-private-key": protected, "ssh-passphrase": passphrase}); answer.code != http.StatusOK {
			t.Fatalf("replacing both = %d %s, want 200", answer.code, answer.body)
		}
		spoil("ssh_private_key")
		f.refuses(t, http.MethodPatch, path, map[string]any{"ssh-passphrase": passphrase}, "ssh-passphrase", "")
	})

	t.Run("another type", func(t *testing.T) {
		vault := f.create(t, "vault", map[string]any{"vault-password": "stored", "ssh-passphrase": ""})
		for name, value := range map[string]any{
			"ssh-private-key": plain, "ssh-passphrase": passphrase, "ssh-become-user": "app", "become-method": "su", "ssh-port": 2222,
		} {
			f.refuses(t, http.MethodPost, f.collection, f.named("vault", map[string]any{"vault-password": "stored", name: value}), name, "")
			f.refuses(t, http.MethodPatch, "/ansible/credentials/"+vault.id, map[string]any{name: value}, name, "")
		}
	})
}

// What a client reads it may send back unchanged, for every type (#1626). A type that does not connect
// to a host shows none of the settings, also when its row holds some from before they were refused.
func TestCredential_ReadThenWriteUnchanged(t *testing.T) {
	f := setupConnectionSettings(t)
	for _, credentialType := range []string{"ssh", "machine-ssh", "vault", "aws", "azure", "gcp", "vmware", "registry"} {
		t.Run(credentialType, func(t *testing.T) {
			created := f.create(t, credentialType, nil)
			path := "/ansible/credentials/" + created.id
			machine := credentialType == "ssh" || credentialType == "machine-ssh"
			for _, stored := range []struct {
				state, user, method string
				port                int
			}{{state: "as created"}, {"with settings from before", "oracle", "su", 2222}} {
				if err := f.db.Exec(`UPDATE ansible_credentials SET ssh_become_user = ?, become_method = ?, ssh_port = ? WHERE id = ?`,
					stored.user, stored.method, stored.port, created.id).Error; err != nil {
					t.Fatal(err)
				}
				read := f.send(t, false, http.MethodGet, path, nil)
				if read.code != http.StatusOK {
					t.Fatalf("GET = %d %s", read.code, read.body)
				}
				if !machine && (string(read.attributes["ssh-port"]) != "null" || string(read.attributes["ssh-become-user"]) != `""` || string(read.attributes["become-method"]) != `""`) {
					t.Errorf("%s: the credential shows settings that do not apply to it: %s", stored.state, read.body)
				}
				same := map[string]any{}
				for name, value := range read.attributes {
					same[name] = value
				}
				if answer := f.send(t, false, http.MethodPatch, path, same); answer.code != http.StatusOK {
					t.Errorf("%s: sending back what was read = %d %s, want 200", stored.state, answer.code, answer.body)
				}
				if answer := f.send(t, false, http.MethodPatch, path, map[string]any{"ssh-port": 0, "ssh-become-user": "", "become-method": "", "ssh-passphrase": ""}); answer.code != http.StatusOK {
					t.Errorf("%s: sending empty settings = %d %s, want 200", stored.state, answer.code, answer.body)
				}
			}
		})
	}
}

// A refused create leaves nothing behind, not even the default project it would have used, and an
// unexpected failure tells the client nothing of its cause.
func TestCredential_CreateRefusedOrFailed(t *testing.T) {
	f := setupConnectionSettings(t)
	defaults := func() (n int64) {
		t.Helper()
		if err := f.db.Model(&models.Project{}).Where("organization_id = ? AND name = 'default'", f.org).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := defaults(); n != 0 {
		t.Fatalf("the organization starts with %d default projects, want none", n)
	}
	f.refuses(t, http.MethodPost, f.collection, f.named("ssh", map[string]any{"ssh-become-user": "a b"}), "ssh-become-user", "")
	f.refuses(t, http.MethodPost, f.collection, f.named("ssh", map[string]any{"ssh-private-key": "not a key"}), "ssh-private-key", notAKey)
	if n := defaults(); n != 0 {
		t.Errorf("refused creates made %d default projects, want none", n)
	}

	broken := ansiblesvc.NewCredentialService(repository.NewAnsibleCredentialRepository(f.db), []byte("a key of no valid length"[:21]))
	*f.service = *broken
	answer := f.send(t, false, http.MethodPost, f.collection, f.named("machine-ssh", map[string]any{"password": "p"}))
	if answer.code != http.StatusInternalServerError || strings.Contains(answer.body, "encrypt") || strings.Contains(answer.body, "crypto/") {
		t.Errorf("a create that cannot encrypt = %d %s, want 500 without the cause", answer.code, answer.body)
	}
}

// An empty become password removes the stored one, as an empty passphrase does, and an absent one leaves it.
func TestCredential_BecomePasswordWrites(t *testing.T) {
	f := setupConnectionSettings(t)
	for _, credentialType := range []string{"ssh", "machine-ssh"} {
		t.Run(credentialType, func(t *testing.T) {
			created := f.create(t, credentialType, map[string]any{"become-password": "first"})
			path := "/ansible/credentials/" + created.id
			for _, step := range []struct {
				attributes map[string]any
				want       string
			}{
				{map[string]any{"description": "not named"}, "first"},
				{map[string]any{"become-password": nil}, "first"},
				{map[string]any{"become-password": "second"}, "second"},
				{map[string]any{"become-password": ""}, ""},
				{map[string]any{"become-password": "third"}, "third"},
			} {
				answer := f.send(t, false, http.MethodPatch, path, step.attributes)
				if answer.code != http.StatusOK {
					t.Fatalf("PATCH %v = %d %s, want 200", step.attributes, answer.code, answer.body)
				}
				if got := string(answer.attributes["has-become-password"]); got != strconv.FormatBool(step.want != "") {
					t.Errorf("has-become-password = %s after %v", got, step.attributes)
				}
				stored, err := f.service.GetDecryptedCredential(uuid.MustParse(created.id))
				if err != nil {
					t.Fatal(err)
				}
				if stored.BecomePassword != step.want {
					t.Errorf("the stored become password is %q after %v, want %q", stored.BecomePassword, step.attributes, step.want)
				}
			}
		})
	}
}

func TestCredentialConnectionSettings_API(t *testing.T) {
	f := setupConnectionSettings(t)
	key, _ := keyPair(t, "")
	created := f.create(t, "ssh", map[string]any{"ssh-private-key": key, "ssh-become-user": "app", "become-method": "su", "ssh-port": 2222})
	path := "/ansible/credentials/" + created.id
	for _, accepted := range []map[string]any{
		{"ssh-become-user": `CORP\deploy`, "become-method": "runas"},
		{"ssh-become-user": "svc_app$"},
		{"ssh-become-user": "deploy@corp.example", "ssh-port": 65535},
	} {
		answer := f.send(t, false, http.MethodPatch, path, accepted)
		if answer.code != http.StatusOK {
			t.Errorf("PATCH %v = %d %s, want 200", accepted, answer.code, answer.body)
		}
		for name, value := range accepted {
			want, _ := json.Marshal(value)
			if got := string(answer.attributes[name]); got != string(want) {
				t.Errorf("%s = %s after a PATCH, want %s", name, got, want)
			}
		}
	}
	for _, refused := range []struct {
		attribute string
		value     any
	}{
		{"ssh-become-user", "-oProxyCommand=x"},
		{"ssh-become-user", "a b"},
		{"ssh-become-user", "a;b"},
		{"ssh-become-user", "$(id)"},
		{"ssh-become-user", "a$b"},
		{"ssh-become-user", `A\B\c`},
		{"ssh-become-user", `\x`},
		{"become-method", "sodu"},
		{"ssh-port", -1},
		{"ssh-port", 70000},
	} {
		attributes := map[string]any{refused.attribute: refused.value}
		f.refuses(t, http.MethodPost, f.collection, f.named("ssh", attributes), refused.attribute, "")
		f.refuses(t, http.MethodPatch, path, attributes, refused.attribute, "")
	}
}

func TestCredential_NoBecomeUserNoPort(t *testing.T) {
	f := setupConnectionSettings(t)
	// shows checks the three settings and the flag, on the write's answer and on a read.
	shows := func(t *testing.T, answer credentialAnswer, user, method, port, applies string) {
		t.Helper()
		if answer.code != http.StatusOK && answer.code != http.StatusCreated {
			t.Fatalf("the write = %d %s", answer.code, answer.body)
		}
		read := f.send(t, false, http.MethodGet, "/ansible/credentials/"+answer.id, nil)
		for source, got := range map[string]map[string]json.RawMessage{"the write": answer.attributes, "a read": read.attributes} {
			for name, want := range map[string]string{"ssh-become-user": user, "become-method": method, "ssh-port": port, "applies-connection-settings": applies} {
				if string(got[name]) != want {
					t.Errorf("%s answers %s = %q, want %s", source, name, got[name], want)
				}
			}
		}
	}

	shows(t, f.create(t, "ssh", nil), `""`, `""`, `null`, `false`)
	shows(t, f.create(t, "ssh", map[string]any{"ssh-become-user": "", "become-method": "", "ssh-port": nil}), `""`, `""`, `null`, `false`)
	shows(t, f.create(t, "machine-ssh", map[string]any{"ssh-port": 0}), `""`, `""`, `null`, `false`)
	shows(t, f.create(t, "ssh", map[string]any{"ssh-become-user": "root", "ssh-port": 22}), `"root"`, `""`, `22`, `true`)
	shows(t, f.create(t, "ssh", map[string]any{"become-method": "su"}), `""`, `"su"`, `null`, `true`)
	// A credential that connects nothing applies nothing.
	shows(t, f.create(t, "vault", map[string]any{"vault-password": "stored"}), `""`, `""`, `null`, `false`)

	created := f.create(t, "ssh", map[string]any{"ssh-become-user": "app", "become-method": "su", "ssh-port": 2222})
	shows(t, created, `"app"`, `"su"`, `2222`, `true`)
	patch := func(attributes map[string]any) credentialAnswer {
		return f.send(t, false, http.MethodPatch, "/ansible/credentials/"+created.id, attributes)
	}
	shows(t, patch(map[string]any{"description": "names none of them"}), `"app"`, `"su"`, `2222`, `true`)
	shows(t, patch(map[string]any{"ssh-port": nil}), `"app"`, `"su"`, `null`, `true`)
	shows(t, patch(map[string]any{"ssh-port": 2200}), `"app"`, `"su"`, `2200`, `true`)
	shows(t, patch(map[string]any{"ssh-port": 0}), `"app"`, `"su"`, `null`, `true`)
	shows(t, patch(map[string]any{"ssh-become-user": ""}), `""`, `"su"`, `null`, `true`)
	shows(t, patch(map[string]any{"become-method": ""}), `""`, `""`, `null`, `false`)
	if row := f.row(t, created.id); row.SSHBecomeUser != "" || row.SSHPort != 0 {
		t.Errorf("the row holds become user %q and port %d, want none", row.SSHBecomeUser, row.SSHPort)
	}
}

func TestCredentialResponses_ShowNoSecret(t *testing.T) {
	f := setupConnectionSettings(t)

	list := func(t *testing.T, asReader bool, query string) (string, []string) {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, f.collection+query, nil)
		if asReader {
			req.Header.Set("X-Test-Reader", "1")
		}
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		var doc struct {
			Meta struct {
				Pagination   map[string]any `json:"pagination"`
				Capabilities []string       `json:"capabilities"`
			} `json:"meta"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("listing the credentials = %d %s (%v)", rec.Code, rec.Body, err)
		}
		if doc.Meta.Pagination == nil {
			t.Error("the list states no pagination")
		}
		return rec.Body.String(), doc.Meta.Capabilities
	}
	for _, query := range []string{"", "?filter[type]=ssh"} {
		if _, capabilities := list(t, false, query); !slices.Contains(capabilities, "connection-settings") {
			t.Errorf("an empty list%s has capabilities %v, want connection-settings", query, capabilities)
		}
	}

	const passphrase = "correct horse battery"
	key, _ := keyPair(t, passphrase)
	// The body between the key's markers, which a response could carry with other line endings.
	secrets := map[string]string{
		"private key": strings.Split(key, "\n")[2], "passphrase": passphrase, "password": "stored-password-1", "become password": "stored-become-1",
	}
	project := map[string]any{
		"ssh-private-key": key, "ssh-passphrase": passphrase, "password": secrets["password"], "become-password": secrets["become password"],
		"ssh-become-user": "app", "become-method": "su", "ssh-port": 2222,
	}
	created := f.create(t, "machine-ssh", project)
	// Organization-wide, so that a grant to read the organization's credentials covers it.
	if err := f.db.Exec(`UPDATE ansible_credentials SET project_id = NULL WHERE id = ?`, created.id).Error; err != nil {
		t.Fatal(err)
	}
	path := "/ansible/credentials/" + created.id
	updated := f.send(t, false, http.MethodPatch, path, map[string]any{"password": secrets["password"], "ssh-passphrase": passphrase})
	read := f.send(t, false, http.MethodGet, path, nil)
	asReader := f.send(t, true, http.MethodGet, path, nil)
	writerList, capabilities := list(t, false, "")
	readerList, _ := list(t, true, "")
	if !slices.Contains(capabilities, "connection-settings") {
		t.Errorf("the list has capabilities %v, want connection-settings", capabilities)
	}
	for response, body := range map[string]string{
		"create": created.body, "update": updated.body, "read": read.body, "a reader's read": asReader.body, "list": writerList, "a reader's list": readerList,
	} {
		for secret, value := range secrets {
			if strings.Contains(body, value) {
				t.Errorf("the response of %s holds the %s", response, secret)
			}
		}
	}
	for who, got := range map[string]credentialAnswer{"the writer": read, "the reader": asReader, "the update": updated} {
		for name, want := range map[string]string{
			"become-method": `"su"`, "ssh-become-user": `"app"`, "ssh-port": `2222`, "has-ssh-passphrase": `true`, "applies-connection-settings": `true`,
		} {
			if string(got.attributes[name]) != want {
				t.Errorf("%s sees %s = %q, want %s", who, name, got.attributes[name], want)
			}
		}
	}

	before := f.row(t, created.id)
	if answer := f.send(t, true, http.MethodPatch, path, map[string]any{"ssh-become-user": "root"}); answer.code != http.StatusForbidden {
		t.Errorf("a reader's PATCH = %d %s, want 403", answer.code, answer.body)
	}
	row := f.row(t, created.id)
	if !reflect.DeepEqual(row, before) {
		t.Error("a reader's PATCH changed the row")
	}
	for column, stored := range map[string]string{
		"private key": row.SSHPrivateKey, "passphrase": row.SSHPassphrase, "password": row.Password, "become password": row.BecomePassword,
	} {
		if stored == "" || strings.Contains(stored, secrets[column]) {
			t.Errorf("the stored %s is empty or not encrypted", column)
		}
	}
}
