// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/hashicorp/go-tfe"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
)

// go-tfe decodes an output's type into a string and refuses the whole list when one is anything
// else, so `terraform output` failed on every workspace with a list, map or object output.
func TestStateVersionOutputs_DecodeWithGoTFE(t *testing.T) {
	object := []any{"object", map[string]any{"a": "string"}}
	want := map[string]struct {
		stored   string // the type as the state file records it
		short    string
		detailed any
	}{
		"text":   {`"string"`, "string", "string"},
		"count":  {`"number"`, "number", "number"},
		"flag":   {`"bool"`, "boolean", "bool"},
		"list":   {`["list","string"]`, "array", []any{"list", "string"}},
		"set":    {`["set","string"]`, "array", []any{"set", "string"}},
		"tuple":  {`["tuple",["string","number"]]`, "array", []any{"tuple", []any{"string", "number"}}},
		"map":    {`["map","string"]`, "map", []any{"map", "string"}},
		"object": {`["object",{"a":"string"}]`, "map", object},
	}
	rows := make([]models.StateVersionOutput, 0, len(want))
	for name, output := range want {
		rows = append(rows, models.StateVersionOutput{ID: "wsout-" + name, Name: name, Type: output.stored, Value: `null`})
	}

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.GET("/api/v2/workspaces/:id/current-state-version-outputs", func(c *gin.Context) {
		jsonapi.WriteDocument(c, http.StatusOK, buildMaterializedOutputs(rows, true, nil))
	})
	srv := httptest.NewServer(router)
	defer srv.Close()
	client, err := tfe.NewClient(&tfe.Config{Address: srv.URL, Token: "t", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}

	list, err := client.StateVersionOutputs.ReadCurrent(t.Context(), "ws-abc")
	if err != nil {
		t.Fatalf("go-tfe cannot read the outputs: %v", err)
	}
	if len(list.Items) != len(want) {
		t.Fatalf("go-tfe decoded %d outputs, want %d", len(list.Items), len(want))
	}
	for _, got := range list.Items {
		if got.Type != want[got.Name].short {
			t.Errorf("%s: type = %q, want %q", got.Name, got.Type, want[got.Name].short)
		}
		if !reflect.DeepEqual(got.DetailedType, want[got.Name].detailed) {
			t.Errorf("%s: detailed-type = %v, want %v", got.Name, got.DetailedType, want[got.Name].detailed)
		}
	}
}

// An object's type names its keys, which can be as private as its values.
func TestWithholdSensitiveTypes(t *testing.T) {
	outputs := buildMaterializedOutputs([]models.StateVersionOutput{
		{Name: "accounts", Type: `["object",{"key-canary":"string"}]`, Sensitive: true},
		{Name: "untyped", Sensitive: true},
		{Name: "plain", Type: `["object",{"a":"string"}]`},
	}, true, nil)
	withholdSensitiveTypes(outputs)

	// "dynamic" and not null: the CLI answers a null detailed-type by reading the whole state.
	want := []any{"dynamic", "dynamic", []any{"object", map[string]any{"a": "string"}}}
	for i, output := range outputs {
		if !reflect.DeepEqual(output.Attributes.DetailedType, want[i]) {
			t.Errorf("%s: detailed-type = %v, want %v", output.Attributes.Name, output.Attributes.DetailedType, want[i])
		}
	}
	if outputs[0].Attributes.Type != "map" {
		t.Errorf("type = %q, want map", outputs[0].Attributes.Type)
	}
}

func TestDecryptOutput(t *testing.T) {
	key, err := crypto.NewCryptoService([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := crypto.NewCryptoService([]byte("fedcba9876543210fedcba9876543210"))
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := key.Encrypt(`"s3cret"`)
	if err != nil {
		t.Fatal(err)
	}
	sealed := models.StateVersionOutput{Value: ciphertext, Sensitive: true, ValueEncrypted: true}

	output := sealed
	if err := decryptOutput(&output, key); err != nil || output.Value != `"s3cret"` || output.ValueEncrypted {
		t.Errorf("with its key: %q, encrypted %v, %v", output.Value, output.ValueEncrypted, err)
	}
	for name, service := range map[string]*crypto.CryptoService{"no key": nil, "another key": otherKey} {
		output := sealed
		if err := decryptOutput(&output, service); err == nil {
			t.Errorf("%s: no error for a value that cannot be decrypted", name)
		}
	}
	plain := models.StateVersionOutput{Value: `"open"`}
	if err := decryptOutput(&plain, nil); err != nil || plain.Value != `"open"` {
		t.Errorf("a value stored in plain text: %q, %v", plain.Value, err)
	}
}
