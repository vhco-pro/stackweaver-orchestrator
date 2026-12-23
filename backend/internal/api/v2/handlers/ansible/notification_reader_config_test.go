// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"reflect"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

func TestReaderConfig(t *testing.T) {
	const address = "https://hooks.example.test/services/token?sig=query"
	for _, tc := range []struct {
		name   string
		kind   models.NotificationType
		config map[string]any
		want   map[string]any
	}{
		{
			"webhook", models.NotificationTypeWebhook,
			map[string]any{"url": address, "method": "POST", "headers": map[string]any{"Authorization": "Bearer x"}, "username": "robot", "skip_tls_verify": true, "extra": "x"},
			map[string]any{"url": "https://hooks.example.test", "method": "POST", "headers": map[string]any{"Authorization": ""}, "username": "robot", "skip_tls_verify": true},
		},
		{
			"email", models.NotificationTypeEmail,
			map[string]any{"host": "smtp.example.test", "port": 587.0, "username": "relay@example.test", "from": "a@example.test", "to": []any{"b@example.test"}, "use_tls": true},
			map[string]any{"host": "smtp.example.test", "port": 587.0, "use_tls": true},
		},
		{"teams", models.NotificationTypeTeams, map[string]any{"url": address, "extra": "x"}, map[string]any{"url": "https://hooks.example.test"}},
		{"an address that does not parse", models.NotificationTypeTeams, map[string]any{"url": "token"}, map[string]any{"url": ""}},
		{"an unknown type", "pager", map[string]any{"key": "x"}, map[string]any{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := readerConfig(tc.kind, tc.config); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("readerConfig = %v, want %v", got, tc.want)
			}
		})
	}
}
