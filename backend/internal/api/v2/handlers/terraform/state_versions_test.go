// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"encoding/json"
	"runtime"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
)

// renderedOutputs decodes the JSON that a client receives.
func renderedOutputs(t *testing.T, rows []models.StateVersionOutput, mask bool, cs *crypto.CryptoService) []jsonapi.Resource[StateVersionOutputAttributes] {
	t.Helper()
	body, err := json.Marshal(buildMaterializedOutputs(rows, mask, cs))
	if err != nil {
		t.Fatal(err)
	}
	var decoded []jsonapi.Resource[StateVersionOutputAttributes]
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatal(err)
	}
	return decoded
}

func TestBuildMaterializedOutputs_Empty(t *testing.T) {
	if result := buildMaterializedOutputs(nil, false, nil); len(result) != 0 {
		t.Errorf("expected 0 outputs for nil rows, got %d", len(result))
	}
}

func TestBuildMaterializedOutputs_ValueAndType(t *testing.T) {
	rows := []models.StateVersionOutput{
		{ID: "wsout-vpc", Name: "vpc_id", Value: `"vpc-abc123"`, Type: `"string"`},
		{ID: "wsout-cnt", Name: "instance_count", Value: `3`, Type: `"number"`},
	}
	result := renderedOutputs(t, rows, false, nil)
	if len(result) != 2 {
		t.Fatalf("expected 2 outputs, got %d", len(result))
	}

	found := false
	for _, output := range result {
		attrs := output.Attributes
		if attrs.Name == "vpc_id" {
			found = true
			if attrs.Value != "vpc-abc123" {
				t.Errorf("vpc_id value = %v, want vpc-abc123 (decoded)", attrs.Value)
			}
			if attrs.Type != "string" {
				t.Errorf("vpc_id type = %v, want string", attrs.Type)
			}
			if output.Type != "state-version-outputs" {
				t.Errorf("output type = %v, want state-version-outputs", output.Type)
			}
			if output.ID != "wsout-vpc" {
				t.Errorf("output id = %v, want wsout-vpc", output.ID)
			}
		}
	}
	if !found {
		t.Error("vpc_id output not found in results")
	}
}

func TestBuildMaterializedOutputs_NumberDecoded(t *testing.T) {
	result := renderedOutputs(t, []models.StateVersionOutput{
		{ID: "wsout-n", Name: "count", Value: `3`},
	}, false, nil)
	if len(result) != 1 {
		t.Fatalf("expected 1 output, got %d", len(result))
	}
	attrs := result[0].Attributes
	// JSON numbers decode to float64.
	if v, ok := attrs.Value.(float64); !ok || v != 3 {
		t.Errorf("count value = %v (%T), want float64(3)", attrs.Value, attrs.Value)
	}
}

func TestBuildMaterializedOutputs_SensitiveMasked(t *testing.T) {
	rows := []models.StateVersionOutput{
		{ID: "wsout-pw", Name: "db_password", Value: `"secret123"`, Type: `"string"`, Sensitive: true},
		{ID: "wsout-ip", Name: "public_ip", Value: `"10.0.0.1"`, Type: `"string"`},
	}
	result := renderedOutputs(t, rows, true, nil)

	for _, output := range result {
		attrs := output.Attributes
		if attrs.Name == "db_password" {
			if attrs.Value != nil {
				t.Errorf("sensitive value should be nil when masked, got %v", attrs.Value)
			}
			if !attrs.Sensitive {
				t.Errorf("sensitive flag should be true, got %v", attrs.Sensitive)
			}
		}
		if attrs.Name == "public_ip" && attrs.Value != "10.0.0.1" {
			t.Errorf("non-sensitive value should be preserved, got %v", attrs.Value)
		}
	}
}

func TestBuildMaterializedOutputs_SensitiveNotMasked(t *testing.T) {
	result := renderedOutputs(t, []models.StateVersionOutput{
		{ID: "wsout-pw", Name: "db_password", Value: `"secret123"`, Sensitive: true},
	}, false, nil)
	if len(result) != 1 {
		t.Fatalf("expected 1 output, got %d", len(result))
	}
	attrs := result[0].Attributes
	if attrs.Value != "secret123" {
		t.Errorf("value should be visible when not masked, got %v", attrs.Value)
	}
}

func TestBuildMaterializedOutputs_EncryptedValueDecrypted(t *testing.T) {
	cs, err := crypto.NewCryptoService([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("crypto: %v", err)
	}
	ciphertext, err := cs.Encrypt(`"secret123"`)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	rows := []models.StateVersionOutput{
		{ID: "wsout-pw", Name: "db_password", Value: ciphertext, Sensitive: true, ValueEncrypted: true},
	}

	// With crypto and no masking, the encrypted value is decrypted back to plaintext.
	result := renderedOutputs(t, rows, false, cs)
	if v := result[0].Attributes.Value; v != "secret123" {
		t.Errorf("encrypted value should decrypt to secret123, got %v", v)
	}

	// With crypto and masking, it is still nulled (TFE behaviour preserved).
	result = renderedOutputs(t, rows, true, cs)
	if v := result[0].Attributes.Value; v != nil {
		t.Errorf("encrypted+masked value should be nil, got %v", v)
	}
}

func TestBuildMaterializedOutputs_EncryptedValueNeverLeaksWithoutKey(t *testing.T) {
	// An encrypted value with no crypto available must be nulled, never emitted as ciphertext.
	rows := []models.StateVersionOutput{
		{ID: "wsout-pw", Name: "db_password", Value: "Y2lwaGVydGV4dA==", Sensitive: true, ValueEncrypted: true},
	}
	result := renderedOutputs(t, rows, false, nil)
	if v := result[0].Attributes.Value; v != nil {
		t.Errorf("encrypted value must be nil without a key, got %v", v)
	}
}

// A resource whose state entry carries `"instances": []` is stored with instance_count 0, and the
// current-state-version-resources document must say 0 for it rather than drop the attribute or
// report 1.
func TestBuildMaterializedResources_ZeroInstanceCountIsReported(t *testing.T) {
	rows := []models.StateVersionResource{
		{ID: "wsres-empty", Address: "null_resource.empty", Mode: "managed", Type: "null_resource", Name: "empty", InstanceCount: 0, StateVersionID: "sv-1"},
		{ID: "wsres-three", Address: "null_resource.three", Mode: "managed", Type: "null_resource", Name: "three", InstanceCount: 3},
	}
	result := buildMaterializedResources(rows)
	if len(result) != 2 {
		t.Fatalf("got %d resources, want 2", len(result))
	}
	if got := result[0].Attributes.InstanceCount; got != 0 {
		t.Errorf("instance-count = %d, want 0", got)
	}
	if got := result[1].Attributes.InstanceCount; got != 3 {
		t.Errorf("instance-count = %d, want 3", got)
	}

	body, err := json.Marshal(result[0].Attributes)
	if err != nil {
		t.Fatalf("marshal attributes: %v", err)
	}
	for _, want := range []string{`"instance-count":0`, `"state-version-id":"sv-1"`} {
		if !strings.Contains(string(body), want) {
			t.Errorf("the document does not carry %s: %s", want, body)
		}
	}
}

func TestStatePushMetadataAllocations(t *testing.T) {
	// Use a state with many small values in an instance, as in the state transfer allocation test.
	raw := []byte(`{"resources":[{"instances":[{"attributes":[` + strings.Repeat(`{},`, 1<<20) +
		`{}]}]}],"serial":9007199254740993,"lineage":"l"}`)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	metadata, err := readStatePushMetadata(raw)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if metadata["serial"] != json.Number("9007199254740993") || metadata["lineage"] != "l" {
		t.Fatalf("reading serial and lineage: serial %v, lineage %v", metadata["serial"], metadata["lineage"])
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > uint64(len(raw))/4 {
		t.Errorf("reading serial and lineage allocated %.2f times the document size, want at most 0.25", float64(allocated)/float64(len(raw)))
	}
}

func TestBuildMaterializedOutputs_LargeValueAllocations(t *testing.T) {
	rows := []models.StateVersionOutput{
		{Name: "values", Value: "[" + strings.Repeat("1,", 1<<19) + "0]"},
	}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	outputs := buildMaterializedOutputs(rows, false, nil)
	runtime.ReadMemStats(&after)
	encoded, err := json.Marshal(outputs[0].Attributes.Value)
	if err != nil || string(encoded) != rows[0].Value {
		t.Fatalf("encoding the stored output: %v, got %d bytes", err, len(encoded))
	}
	allocated := after.TotalAlloc - before.TotalAlloc
	t.Logf("projecting a %d-byte output allocated %d bytes", len(encoded), allocated)
	if allocated > 2*uint64(len(encoded)) {
		t.Errorf("projecting a %d-byte output allocated %d bytes", len(encoded), allocated)
	}
}
