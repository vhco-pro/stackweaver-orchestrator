// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package team_sync

import (
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestParseGroupOrganizations(t *testing.T) {
	const (
		orgA = "2c69770e-8718-4ea9-b42a-d3acd97fe627"
		orgB = "d6761bf7-61c0-4021-932f-4d4e6410a425"
	)
	allowed := map[string][]uuid.UUID{
		"idp-one": {uuid.MustParse(orgA), uuid.MustParse(orgB)},
		"idp-two": {uuid.MustParse(orgB)},
	}
	for _, tc := range []struct {
		name, value string
		present     bool
		want        map[string][]uuid.UUID
		badEntry    *string
	}{
		{name: "unset"},
		{name: "empty", present: true, badEntry: new("")},
		{name: "spaces only", value: "   ", present: true, badEntry: new("   ")},
		{name: "missing equals", value: "idp-one", present: true, badEntry: new("idp-one")},
		{name: "empty provider", value: " =" + orgA, present: true, badEntry: new(" =" + orgA)},
		{name: "empty organization", value: "idp-one=", present: true, badEntry: new("idp-one=")},
		{name: "organization name", value: "idp-one=engineering", present: true, badEntry: new("idp-one=engineering")},
		{name: "invalid UUID wrapper", value: "idp-one=x" + orgA + "y", present: true, badEntry: new("idp-one=x" + orgA + "y")},
		{name: "empty trailing entry", value: "idp-one=" + orgA + ",", present: true, badEntry: new("")},
		{name: "several organizations and providers", value: " idp-one = " + orgA + ", idp-one=" + orgB + ", idp-two = " + orgB + " ", present: true, want: allowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseGroupOrganizations(tc.value, tc.present)
			if tc.badEntry != nil {
				if err == nil || !strings.Contains(err.Error(), "OIDC_GROUP_ORGANIZATIONS") ||
					!strings.Contains(err.Error(), strconv.Quote(*tc.badEntry)) {
					t.Fatalf("parsing %q gave %v, want a diagnostic naming the variable and entry %q", tc.value, err, *tc.badEntry)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Errorf("parsing %q gave %v, %v, want %v", tc.value, got, err, tc.want)
			}
		})
	}
}
