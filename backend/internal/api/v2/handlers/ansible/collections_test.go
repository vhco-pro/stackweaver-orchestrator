// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/stretchr/testify/require"
)

func TestListPreInstalledCollections_BundledVMwareVersions(t *testing.T) {
	response := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(response)
	ctx.Request = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v2/ansible/collections/pre-installed", nil)
	new(CollectionsHandler).ListPreInstalledCollections(ctx)

	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	var document struct {
		Data []jsonapi.Resource[CollectionAttributes] `json:"data"`
	}
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &document))

	// These versions come from the collection manifests in Ansible 14.2.0,
	// pinned by runner-images/ansible/uv.lock.
	versions := make(map[string]string)
	for _, collection := range document.Data {
		if collection.ID == "community.vmware" || collection.Attributes.Namespace == "vmware" {
			require.Equal(t, "pre-installed", collection.Attributes.Source)
			versions[collection.ID] = collection.Attributes.Version
		}
	}
	require.Equal(t, map[string]string{
		"community.vmware":   "6.2.1",
		"vmware.vmware":      "2.9.0",
		"vmware.vmware_rest": "4.11.0",
	}, versions)
}
