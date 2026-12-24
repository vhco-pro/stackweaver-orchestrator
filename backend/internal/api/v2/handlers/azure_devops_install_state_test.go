// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"testing"

	"github.com/google/uuid"
)

func TestAzureDevOpsInstallState_IsReadByItsFieldsAlone(t *testing.T) {
	before := oauthStateSecret
	SetOAuthStateSecret([]byte("state-secret-for-test"))
	t.Cleanup(func() { oauthStateSecret = before })
	user, other := uuid.New(), uuid.New()

	started, ok := readAzureDevOpsInstallState(mintAzureDevOpsInstallState("org", "acme", "/back?a=b|c", user))
	if !ok || started.orgName != "org" || started.adoOrg != "acme" || started.userID != user {
		t.Errorf("read %+v, %v", started, ok)
	}
	for _, adoOrg := range []string{"acme|x", "acme|%2F|" + other.String() + "." + uuid.NewString()} {
		if started, ok := readAzureDevOpsInstallState(mintAzureDevOpsInstallState("org", adoOrg, "/back", user)); ok {
			t.Errorf("%q: read %+v, want a refusal", adoOrg, started)
		}
	}
}
