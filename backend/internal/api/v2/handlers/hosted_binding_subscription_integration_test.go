// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// The deployment's hosted binding carries its subscription into every organization's binding list and
// into the decision of a hosted attempt, which keeps it (#1600, D3, AC-11).
func TestHostedBindingSubscription(t *testing.T) {
	f := setupWorkItemRunner(t)
	hosted, hostedPool, runner := f.hostedCapacity(t, "hosted-workload-identity")
	configure := func(subscription string) {
		repository.SetHostedBinding(&repository.HostedBindingConfig{
			Name: "hosted-workload-identity", Mechanism: models.IdentityMechanismAzureWorkloadIdentity, ServiceAccount: "stackweaver-hosted-identity",
			Annotations:         map[string]string{"azure.workload.identity/client-id": "11111111-2222-3333-4444-555555555555"},
			AzureSubscriptionID: subscription,
		})
	}
	configure(bindingSubscription)

	for name, org := range map[string]uuid.UUID{"organization A": f.orgA, "organization B": *f.runnerB1.OrganizationID} {
		b, err := repository.NewIdentityBindingRepository(f.db).Hosted(org)
		if err != nil {
			t.Fatal(err)
		}
		if got := identityBindingResource(b).Attributes.AzureSubscriptionID; got != bindingSubscription {
			t.Errorf("%s sees the hosted binding with subscription %q, want %q", name, got, bindingSubscription)
		}
	}

	job := f.runningJob(t, hostedPool, runner)
	f.selectOnProject(t, hosted)
	subscription := func(when string) {
		t.Helper()
		if code, _ := f.mintJobToken(t, f.r, f.svc, "hosted", job.ID.String(), "job"); code != http.StatusOK {
			t.Fatalf("%s: minting the job token = %d", when, code)
		}
		var stored models.AnsibleJob
		if err := f.db.First(&stored, "id = ?", job.ID).Error; err != nil {
			t.Fatal(err)
		}
		if got := stored.Placement.AzureSubscription(stored.Attempt); got != bindingSubscription {
			t.Errorf("%s: the hosted attempt's decision holds subscription %q, want %q", when, got, bindingSubscription)
		}
		var arts runnercontract.AnsibleArtifacts
		arts, _ = ansibleArtifacts(t, f.r, job.ID)
		wantVariable(t, arts.EnvironmentVars, "AZURE_SUBSCRIPTION_ID", bindingSubscription)
	}
	subscription("first token")
	configure(subscriptionTwo)
	subscription("after the deployment's setting changed")
}
