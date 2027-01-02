// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"golang.org/x/crypto/ssh"
)

// A machine credential stores and answers its key's signed certificate, without the white space around it, and
// a write that would leave it beside another key is refused at the attribute it sent.
func TestCredentialSSHCertificate(t *testing.T) {
	f := setupCredentialDelete(t)
	_, authorityKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authority, err := ssh.NewSignerFromKey(authorityKey)
	if err != nil {
		t.Fatal(err)
	}
	certified := func() (key, certificate string) {
		_, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := ssh.NewSignerFromKey(private)
		if err != nil {
			t.Fatal(err)
		}
		block, err := ssh.MarshalPrivateKey(private, "")
		if err != nil {
			t.Fatal(err)
		}
		signed := &ssh.Certificate{Key: signer.PublicKey(), CertType: ssh.UserCert, ValidPrincipals: []string{"deploy"}, ValidBefore: ssh.CertTimeInfinity}
		if err := signed.SignCert(rand.Reader, authority); err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(block)), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signed)))
	}
	send := func(method, path string, attributes map[string]any) (code int, id, certificate, pointer string) {
		t.Helper()
		body, err := json.Marshal(map[string]any{"data": map[string]any{"type": "ansible-credentials", "attributes": attributes}})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/vnd.api+json")
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		var doc struct {
			Data struct {
				ID         string `json:"id"`
				Attributes struct {
					Certificate string `json:"ssh-certificate"`
				} `json:"attributes"`
			} `json:"data"`
			Errors []struct {
				Source struct {
					Pointer string `json:"pointer"`
				} `json:"source"`
			} `json:"errors"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &doc)
		if len(doc.Errors) > 0 {
			pointer = strings.TrimPrefix(doc.Errors[0].Source.Pointer, "/data/attributes/")
		}
		return rec.Code, doc.Data.ID, doc.Data.Attributes.Certificate, pointer
	}
	key, certificate := certified()
	otherKey, otherCertificate := certified()
	collection := "/organizations/creddel-org-" + f.sfx + "/ansible/credentials"

	code, _, _, pointer := send(http.MethodPost, collection, map[string]any{"name": "bad-" + f.sfx, "credential-type": "ssh", "ssh-private-key": key, "ssh-certificate": otherCertificate})
	if code != http.StatusUnprocessableEntity || pointer != "ssh-certificate" {
		t.Errorf("another key's certificate = %d at %q, want 422 at ssh-certificate", code, pointer)
	}
	code, id, stored, _ := send(http.MethodPost, collection, map[string]any{"name": "cert-" + f.sfx, "credential-type": "ssh", "ssh-private-key": key, "ssh-certificate": certificate + "\n"})
	if code != http.StatusCreated || stored != certificate {
		t.Fatalf("create = %d with certificate %q, want 201 with the one that was sent", code, stored)
	}
	t.Cleanup(func() { f.db.Delete(&models.AnsibleCredential{}, "id = ?", id) })
	for _, step := range []struct {
		name       string
		attributes map[string]any
		code       int
		want       string // the certificate, or the attribute that is refused
	}{
		{"another change", map[string]any{"description": "changed"}, http.StatusOK, certificate},
		{"null", map[string]any{"ssh-certificate": nil}, http.StatusOK, certificate},
		{"another key alone", map[string]any{"ssh-private-key": otherKey}, http.StatusUnprocessableEntity, "ssh-private-key"},
		{"another certificate alone", map[string]any{"ssh-certificate": otherCertificate}, http.StatusUnprocessableEntity, "ssh-certificate"},
		{"both", map[string]any{"ssh-private-key": otherKey, "ssh-certificate": otherCertificate}, http.StatusOK, otherCertificate},
		{"an empty one", map[string]any{"ssh-certificate": ""}, http.StatusOK, ""},
	} {
		code, _, answered, refused := send(http.MethodPatch, "/ansible/credentials/"+id, step.attributes)
		if code != step.code || answered+refused != step.want {
			t.Errorf("%s = %d %q%q, want %d %q", step.name, code, answered, refused, step.code, step.want)
		}
	}
}
