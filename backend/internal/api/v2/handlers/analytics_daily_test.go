// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestAnalyticsDailyBucketsRespectExclusiveEnd(t *testing.T) {
	for _, tc := range []struct {
		name  string
		until string
		days  int
	}{
		{"midnight", "2026-10-08T00:00:00Z", 7},
		{"partial day", "2026-10-08T00:00:01Z", 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodGet,
				"/api/v2/organizations/acme/analytics?since=2026-10-01T00:00:00Z&until="+tc.until, nil)
			window, _, err := parseAnalyticsWindow(c)
			require.NoError(t, err)
			daily := dailyPayload(nil, nil, nil, window)
			require.Len(t, daily, tc.days)
			for i, day := range daily {
				require.Equal(t, fmt.Sprintf("2026-10-%02d", i+1), day.Date)
			}
		})
	}
}
