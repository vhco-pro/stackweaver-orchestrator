// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

func TestBoundCloud(t *testing.T) {
	id := uuid.New()
	bound := func(mechanism string, attempt int) models.JobPlacement {
		return models.JobPlacement{IdentityAttempt: attempt, Identity: &models.PlacementIdentity{BindingID: &id, Mechanism: mechanism}}
	}
	for _, tt := range []struct {
		name      string
		placement models.JobPlacement
		attempt   int
		want      string
	}{
		{"IRSA", bound(models.IdentityMechanismAWSIRSA, 2), 2, cloudAWS},
		{"pod identity", bound(models.IdentityMechanismAWSPodIdentity, 1), 1, cloudAWS},
		{"Azure", bound(models.IdentityMechanismAzureWorkloadIdentity, 1), 1, cloudAzure},
		{"GCP", bound(models.IdentityMechanismGCPWorkloadIdentity, 1), 1, cloudGCP},
		{"attempt zero is the first", bound(models.IdentityMechanismAWSIRSA, 1), 0, cloudAWS},
		{"an earlier attempt's decision", bound(models.IdentityMechanismAWSIRSA, 1), 2, ""},
		{"platform identity", models.JobPlacement{IdentityAttempt: 1, Identity: &models.PlacementIdentity{Mechanism: models.PlacementMechanismPlatform}}, 1, ""},
		{"no decision", models.JobPlacement{}, 1, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := boundCloud(tt.placement, tt.attempt); got != tt.want {
				t.Errorf("boundCloud = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestOwnCredentials(t *testing.T) {
	for _, tt := range []struct {
		name  string
		cloud string
		env   map[string]string
		want  bool
	}{
		{"Azure client secret", cloudAzure, map[string]string{"ARM_CLIENT_SECRET": "s"}, true},
		{"Azure managed identity", cloudAzure, map[string]string{"ARM_USE_MSI": "true"}, true},
		{"Azure OIDC turned off", cloudAzure, map[string]string{"ARM_USE_OIDC": "false"}, true},
		{"Azure OIDC turned on", cloudAzure, map[string]string{"ARM_USE_OIDC": "true"}, false},
		{"another Azure client", cloudAzure, map[string]string{"ARM_CLIENT_ID": "c"}, false},
		{"an AWS token file", cloudAWS, map[string]string{"AWS_WEB_IDENTITY_TOKEN_FILE": "/t"}, true},
		{"another AWS role", cloudAWS, map[string]string{"AWS_ROLE_ARN": "r"}, false},
		{"a Google key", cloudGCP, map[string]string{"GOOGLE_CREDENTIALS": "{}"}, true},
		{"a Vault token", cloudVault, map[string]string{"VAULT_TOKEN": "t"}, true},
		{"an empty value", cloudVault, map[string]string{"VAULT_TOKEN": ""}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := ownCredentials(tt.cloud, tt.env); got != tt.want {
				t.Errorf("ownCredentials = %v, want %v", got, tt.want)
			}
		})
	}
}
