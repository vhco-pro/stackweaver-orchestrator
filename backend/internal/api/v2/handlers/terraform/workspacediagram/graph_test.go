// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package workspacediagram

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/vhco-pro/stackgraph/pkg/mapping"
)

func TestProjectUsesInstanceRelationshipsAndSafeFields(t *testing.T) {
	registry, err := mapping.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	graph, err := Project(t.Context(), []byte(`{
	  "version":4,"outputs":{"hidden":{"value":"do-not-return"}},
	  "resources":[
	    {"mode":"managed","type":"terraform_data","name":"app","provider":"provider[\"terraform.io/builtin/terraform\"]","instances":[
	      {"index_key":"api","attributes":{"id":"do-not-return"}},{"index_key":"worker","attributes":{"id":"do-not-return"}}]},
	    {"mode":"managed","type":"terraform_data","name":"gateway","provider":"provider[\"terraform.io/builtin/terraform\"]","instances":[
	      {"dependencies":["terraform_data.app[\"api\"]"]}]},
	    {"mode":"managed","type":"terraform_data","name":"monitor","provider":"provider[\"terraform.io/builtin/terraform\"]","instances":[
	      {"dependencies":["terraform_data.app"]}]},
	    {"mode":"data","type":"terraform_data","name":"app","provider":"provider[\"terraform.io/builtin/terraform\"]","instances":[{}]}
	  ]}`), registry)
	if err != nil {
		t.Fatal(err)
	}
	if len(graph.Nodes) != 4 || len(graph.Edges) != 2 || len(graph.InstanceEdges) != 3 {
		t.Fatalf("unexpected projected counts: %+v", graph)
	}
	for _, link := range graph.InstanceEdges {
		if link.Source == "terraform_data.gateway" && (link.Target != `terraform_data.app["api"]` || link.Scope != "") {
			t.Fatalf("gateway must depend on its exact instance: %+v", link)
		}
		if link.Source == "terraform_data.monitor" && link.Scope != "configuration" {
			t.Fatalf("unindexed dependency must carry its scope: %+v", link)
		}
	}
	raw, err := json.Marshal(graph)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "do-not-return") {
		t.Fatal("state facts appeared in the graph projection")
	}
}

func TestProjectRetainsCommonModuleContextAndProviderGrouping(t *testing.T) {
	registry, err := mapping.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	graph, err := Project(t.Context(), []byte(`{
	  "version":4,
	  "resources":[
	    {"mode":"managed","type":"aws_vpc","name":"main","provider":"provider[\"registry.terraform.io/hashicorp/aws\"]","instances":[{"attributes":{"id":"vpc-012"}}]},
	    {"mode":"managed","type":"aws_subnet","name":"public","provider":"provider[\"registry.terraform.io/hashicorp/aws\"]","instances":[{"attributes":{"id":"subnet-abc","vpc_id":"vpc-012"},"dependencies":["aws_vpc.main"]}]},
	    {"module":"module.cluster[\"east\"].module.jobs","mode":"managed","type":"terraform_data","name":"worker","provider":"provider[\"terraform.io/builtin/terraform\"]","instances":[{"dependencies":["module.cluster.module.queue.terraform_data.work"]}]},
	    {"module":"module.cluster[\"east\"].module.queue[1]","mode":"managed","type":"terraform_data","name":"work","provider":"provider[\"terraform.io/builtin/terraform\"]","instances":[{}]},
	    {"module":"module.cluster[\"east\"].module.jobs","mode":"managed","type":"terraform_data","name":"unsure","provider":"provider[\"terraform.io/builtin/terraform\"]","instances":[{"dependencies":["module.cluster.module.store.terraform_data.work"]}]},
	    {"module":"module.cluster[\"east\"].module.store[1]","mode":"managed","type":"terraform_data","name":"work","provider":"provider[\"terraform.io/builtin/terraform\"]","instances":[{}]},
	    {"module":"module.cluster[\"east\"].module.store[2]","mode":"managed","type":"terraform_data","name":"work","provider":"provider[\"terraform.io/builtin/terraform\"]","instances":[{}]},
	    {"module":"module.cluster[\"west\"].module.queue[1]","mode":"managed","type":"terraform_data","name":"work","provider":"provider[\"terraform.io/builtin/terraform\"]","instances":[{}]}
	  ]}`), registry)
	if err != nil {
		t.Fatal(err)
	}
	var upstream int
	var grouped bool
	for _, node := range graph.Nodes {
		if node.Name == "public" {
			grouped = node.Parent == "aws_vpc.main" && node.Group
		}
	}
	for _, link := range graph.InstanceEdges {
		// The state does not say which of the two stores it needs, so there is no line to either.
		if strings.HasSuffix(link.Source, "terraform_data.unsure") {
			t.Fatalf("a dependency on one of two module uses must not be guessed: %+v", link)
		}
		if strings.HasSuffix(link.Source, "terraform_data.worker") {
			upstream++
			if !strings.HasPrefix(link.Target, `module.cluster["east"].`) || link.Scope != "configuration" {
				t.Fatalf("wrong module instance: %+v", link)
			}
		}
	}
	if !grouped || upstream != 1 {
		t.Fatalf("expected VPC containment and the east queue: grouped=%t, upstream=%d", grouped, upstream)
	}
}

// moduleState is a module used with for_each: each of its instances has ten resources, and each of
// those depends on five others of the same module instance. OpenTofu records a dependency without
// the module keys.
func moduleState(t *testing.T, keys int, dependencies func(resource int) []string) []byte {
	t.Helper()
	var resources []map[string]any
	for key := range keys {
		for resource := range 10 {
			resources = append(resources, map[string]any{
				"module": fmt.Sprintf(`module.app["k%d"]`, key), "mode": "managed", "type": "terraform_data",
				"name": fmt.Sprintf("r%d", resource), "provider": `provider["terraform.io/builtin/terraform"]`,
				"instances": []map[string]any{{"dependencies": dependencies(resource)}},
			})
		}
	}
	raw, err := json.Marshal(map[string]any{"version": 4, "resources": resources})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func fiveOthers(resource int) []string {
	out := make([]string, 0, 5)
	for step := 1; step <= 5; step++ {
		out = append(out, fmt.Sprintf("module.app.terraform_data.r%d", (resource+step)%10))
	}
	return out
}

func TestProjectDrawsAModuleUsedManyTimes(t *testing.T) {
	registry, err := mapping.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	graph, err := Project(t.Context(), moduleState(t, 20, fiveOthers), registry)
	if err != nil {
		t.Fatalf("200 instances with 1000 links are within every limit: %v", err)
	}
	if len(graph.InstanceEdges) != 1000 {
		t.Fatalf("want 1000 links, got %d", len(graph.InstanceEdges))
	}
}

func TestProjectCountsARepeatedDependencyOnce(t *testing.T) {
	registry, err := mapping.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	repeated := make([]string, 200)
	for i := range repeated {
		repeated[i] = "module.app.terraform_data.r1"
	}
	graph, err := Project(t.Context(), moduleState(t, 20, func(resource int) []string {
		if resource == 0 {
			return repeated
		}
		return nil
	}), registry)
	if err != nil {
		t.Fatalf("20 distinct dependencies are within every limit: %v", err)
	}
	if len(graph.InstanceEdges) != 20 {
		t.Fatalf("want 20 links, got %d", len(graph.InstanceEdges))
	}
}

func TestProjectStopsWhenTheRequestEnds(t *testing.T) {
	registry, err := mapping.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Project(ctx, moduleState(t, 20, fiveOthers), registry); !errors.Is(err, context.Canceled) {
		t.Fatalf("want the cancellation, got %v", err)
	}
}
