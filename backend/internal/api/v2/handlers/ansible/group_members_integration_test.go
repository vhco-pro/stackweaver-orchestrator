// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// TestGroupAnswerNamesItsHosts: a group's hosts relationship holds every member, also a host that is in
// two of the groups, in a read and in the answer to an update.
func TestGroupAnswerNamesItsHosts(t *testing.T) {
	f := setupGroupParents(t)
	var hosts []string
	for range 2 {
		host := &models.AnsibleInventoryHost{ID: uuid.New(), InventoryID: f.inventory, Name: "grpmember-" + uuid.NewString()[:8], Enabled: true}
		if err := f.db.Create(host).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := f.repo.DeleteHost(host.ID); err != nil {
				t.Errorf("removing the host: %v", err)
			}
		})
		if err := f.repo.AddHostToGroup(host.ID, f.own.ID); err != nil {
			t.Fatal(err)
		}
		hosts = append(hosts, host.ID.String())
	}
	if err := f.repo.AddHostToGroup(uuid.MustParse(hosts[0]), f.ownParent.ID); err != nil {
		t.Fatal(err)
	}
	slices.Sort(hosts)

	for _, tt := range []struct {
		name, method, body string
	}{
		{"a read", http.MethodGet, ""},
		{"an update", http.MethodPatch, neighbourDocument(t, "ansible-groups", map[string]any{"description": "d"}, nil, nil)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			code, body := f.send(t, tt.method, "/api/v2/ansible/groups/"+f.own.ID.String(), tt.body)
			var doc struct {
				Data struct {
					Relationships struct {
						Hosts struct {
							Data []struct{ ID, Type string }
						}
					}
				}
			}
			if err := json.Unmarshal(body, &doc); err != nil || code != http.StatusOK {
				t.Fatalf("status %d, %v: %s", code, err, body)
			}
			var got []string
			for _, host := range doc.Data.Relationships.Hosts.Data {
				if host.Type != "ansible-hosts" {
					t.Errorf("a member of type %q", host.Type)
				}
				got = append(got, host.ID)
			}
			slices.Sort(got)
			if !slices.Equal(got, hosts) {
				t.Errorf("the group names the hosts %v, want %v", got, hosts)
			}
		})
	}

	groups, _, err := f.inventories.ListGroups(t.Context(), f.inventory, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	members := map[string]int{}
	for _, group := range formatGroupsResponse(groups, nil) {
		members[group.ID] = len(group.Relationships.(GroupRelationships).Hosts.Data)
	}
	if members[f.own.ID.String()] != 2 || members[f.ownParent.ID.String()] != 1 {
		t.Errorf("the list names %d and %d hosts, want 2 and 1", members[f.own.ID.String()], members[f.ownParent.ID.String()])
	}
}
