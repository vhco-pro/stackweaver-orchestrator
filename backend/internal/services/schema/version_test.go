// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package schema

import (
	"errors"
	"strings"
	"testing"
)

func TestBinaryVersion(t *testing.T) {
	tests := []struct {
		override string
		want     int
		wantErr  bool
	}{
		{"", baseVersion, false},
		{"3", 3, false},
		{"0", 0, true},
		{"-1", 0, true},
		{"two", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.override, func(t *testing.T) {
			old := versionOverride
			versionOverride = tt.override
			t.Cleanup(func() { versionOverride = old })
			got, err := BinaryVersion()
			if (err != nil) != tt.wantErr || got != tt.want {
				t.Fatalf("BinaryVersion() = %d, %v; want %d, error %v", got, err, tt.want, tt.wantErr)
			}
		})
	}
}

func TestCheckVersion(t *testing.T) {
	tests := []struct {
		name                          string
		binary, published, inProgress int
		refused                       bool
	}{
		{"unversioned database", 1, 0, 0, false},
		{"older database", 2, 1, 1, false},
		{"same version", 2, 2, 2, false},
		{"newer published version", 1, 2, 2, true},
		{"newer migration started and failed", 1, 1, 2, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckVersion(tt.binary, tt.published, tt.inProgress)
			var newer *NewerVersionError
			if got := errors.As(err, &newer); got != tt.refused {
				t.Fatalf("CheckVersion(%d, %d, %d) = %v; refused %v", tt.binary, tt.published, tt.inProgress, err, tt.refused)
			}
			if tt.refused && !strings.Contains(err.Error(), "version") {
				t.Fatalf("refusal %q does not name the versions", err)
			}
		})
	}
}
