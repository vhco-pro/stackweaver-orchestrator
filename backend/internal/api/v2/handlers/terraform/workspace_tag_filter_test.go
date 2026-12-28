// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"context"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/gin-gonic/gin"
)

// TestWorkspaceSearchParsesTagFilters covers query-param parsing of the three filter forms.
func TestWorkspaceSearchParsesTagFilters(t *testing.T) {
	gin.SetMode(gin.TestMode)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequestWithContext(context.Background(), "GET", "/?search[tags]=env,+team+&search[exclude-tags]=secret"+
		"&filter[tagged][0][key]=env&filter[tagged][0][value]=prod&filter[tagged][1][key]=team"+
		"&filter[tagged][2][key]=empty&filter[tagged][2][value]="+
		"&filter[tagged][3][key]=owner&filter[tagged][3][value]=&filter[tagged][3][match-empty]=true", nil)

	filter, native, counts, err := parseWorkspaceSearch(c)
	if err != nil || native || counts {
		t.Fatalf("parsing TFE tag filters returned native=%v counts=%v err=%v", native, counts, err)
	}
	if !slices.Equal(filter.IncludeTagKeys, []string{"env", "team"}) || !slices.Equal(filter.ExcludeTagKeys, []string{"secret"}) {
		t.Fatalf("include = %v, exclude = %v", filter.IncludeTagKeys, filter.ExcludeTagKeys)
	}
	tags := filter.Tags
	if len(tags) != 4 || tags[0].Key != "env" || tags[0].Value == nil || *tags[0].Value != "prod" ||
		tags[1].Key != "team" || tags[1].Value != nil || tags[2].Key != "empty" || tags[2].Value != nil {
		t.Fatalf("tags = %+v, want env=prod, key-only filters for team and empty, and an exact owner filter", tags)
	}
	if tags[3].Key != "owner" || tags[3].Value == nil || *tags[3].Value != "" {
		t.Fatalf("owner filter = %+v, want an exact empty value", tags[3])
	}
}
