// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What replaces a job template's callback key.
//
//	go test -tags integration -count=1 ./internal/api/v2/handlers/ansible/ -run 'TestCallbackKey'

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"testing"
)

// Turning callbacks off discards the key, and turning them on creates one.
func TestCallbackKey(t *testing.T) {
	f := setupNeighbourScope(t)
	path := "/api/v2/ansible/job-templates/" + f.template.String()
	set := func(on string) string {
		t.Helper()
		code, body := f.call(t, http.MethodPatch, path, `{"data":{"type":"ansible-job-templates","attributes":{"allow-callbacks":`+on+`}}}`)
		if code != http.StatusOK {
			t.Fatalf("PATCH allow-callbacks %s = %d: %s", on, code, body)
		}
		return callbackKey(t, body)
	}
	first := set("true")
	if first == "" {
		t.Fatal("turning callbacks on gave no key")
	}
	if again := set("true"); again != first {
		t.Error("saving callbacks as they were changed the key")
	}
	if off := set("false"); off != "" {
		t.Error("turning callbacks off kept the key")
	}
	second := set("true")
	if second == "" || second == first {
		t.Error("turning callbacks on again gave no new key")
	}
}

func callbackKey(t *testing.T, body []byte) string {
	t.Helper()
	var doc struct {
		Data struct {
			Attributes struct {
				Key string `json:"host-config-key"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Data.Attributes.Key
}
