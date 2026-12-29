// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package rbac

import (
	"context"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

// Every permission a grant can give has a level in permissionLevels, and what a grant that only reads
// gives is at read. A permission added without one is reported to an admin key only, and fails here
// until someone decides (#1481, AC-10).
func TestReportedPermissions_AreClassified(t *testing.T) {
	s := &Service{}
	classified := func(from string, perms map[Permission]bool, readsOnly bool) {
		t.Helper()
		for perm := range perms {
			level, ok := permissionLevels[perm]
			switch {
			case !ok:
				t.Errorf("%s gives %s, which has no level in permissionLevels", from, perm)
			case levelRank[level] == 0:
				t.Errorf("%s has the unknown level %q", perm, level)
			case readsOnly && level != "read":
				t.Errorf("%s only reads and gives %s, which is at %s", from, perm, level)
			}
		}
	}

	classified("the owners team", ownerPermissions(), false)

	// Each flag of an organization access grant by itself.
	flags := 0
	for _, field := range reflect.VisibleFields(reflect.TypeFor[models.TeamOrganizationAccess]()) {
		if field.Type.Kind() != reflect.Bool {
			continue
		}
		flags++
		access := &models.TeamOrganizationAccess{}
		reflect.ValueOf(access).Elem().FieldByIndex(field.Index).SetBool(true)
		perms := s.getPermissionsFromOrganizationAccess(access)
		if len(perms) == 0 {
			t.Errorf("organization access %s gives no permission", field.Name)
		}
		classified("organization access "+field.Name, perms, strings.HasPrefix(field.Name, "Read") || field.Name == "AccessSecretTeams")
	}
	if flags == 0 {
		t.Fatal("found no flag on an organization access grant")
	}

	// A project grant, which is also what caps a project key.
	for _, level := range []string{"read", "write", "maintain", "admin"} {
		access := &models.TeamProjectAccess{Access: &level}
		classified("project access "+level, s.reachOfProjectAccess(access).perms, level == "read")
	}
	custom, granted := "custom", true
	for _, tc := range []struct {
		level     string
		readsOnly bool
	}{{"read", true}, {"read-outputs", true}, {"plan", false}, {"apply", false}, {"update", false}, {"manage", false}, {"write", false}, {"delete", false}} {
		access := &models.TeamProjectAccess{Access: &custom}
		v := reflect.ValueOf(access).Elem()
		for _, field := range reflect.VisibleFields(v.Type()) {
			switch {
			case field.Name == "Access":
			case field.Type == reflect.TypeFor[*string]():
				v.FieldByIndex(field.Index).Set(reflect.ValueOf(&tc.level))
			case field.Type == reflect.TypeFor[*bool]() && !tc.readsOnly:
				v.FieldByIndex(field.Index).Set(reflect.ValueOf(&granted))
			}
		}
		classified("custom project access at "+tc.level, s.reachOfProjectAccess(access).perms, tc.readsOnly)
	}

	// Pin the permissions that need admin scope.
	var admin []Permission
	for perm, level := range permissionLevels {
		if level == "admin" {
			admin = append(admin, perm)
		}
	}
	slices.Sort(admin)
	if want := []Permission{
		PermissionOrgAdmin, PermissionOrgManageAgentPools, PermissionOrgManageMembership,
		PermissionOrgManageOrganizationAccess, PermissionOrgManageTeams, PermissionOrgManageVCSSettings,
		PermissionOrgManageWorkloadIdentity,
	}; !slices.Equal(admin, want) {
		t.Errorf("the permissions at admin are %v, want %v", admin, want)
	}
}

func TestReportedPermissions_UnknownNeedsAdmin(t *testing.T) {
	const unknown Permission = "org:added-later"
	held := map[Permission]bool{unknown: true, PermissionOrgManageTeams: true, PermissionOrgManageProjects: true, PermissionOrgReadProjects: true}
	for level, want := range map[string][]Permission{
		"read":  {PermissionOrgReadProjects},
		"write": {PermissionOrgManageProjects, PermissionOrgReadProjects},
		"admin": {unknown, PermissionOrgManageProjects, PermissionOrgManageTeams, PermissionOrgReadProjects},
		// A key that names no level reports nothing.
		"":                nil,
		LevelUnrestricted: {unknown, PermissionOrgManageProjects, PermissionOrgManageTeams, PermissionOrgReadProjects},
	} {
		ctx := WithRequestKey(context.Background(), RequestKey{Level: level})
		if got := slices.Sorted(maps.Keys(withinKeyLevel(ctx, held))); !slices.Equal(got, want) {
			t.Errorf("a key at %q reports %v, want %v", level, got, want)
		}
	}
	if got := withinKeyLevel(context.Background(), held); !maps.Equal(got, held) {
		t.Errorf("a request without a key reports %v, want %v", got, held)
	}
}
