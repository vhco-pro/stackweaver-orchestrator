// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package workspacediagram

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// schemaNames are the provider names of nested.txt by provider source.
var schemaNames = map[string]string{
	"registry.opentofu.org/hashicorp/aws": "aws", "registry.opentofu.org/hashicorp/azurerm": "azure",
	"registry.opentofu.org/hashicorp/google": "google", "registry.opentofu.org/hashicorp/google-beta": "google",
	"registry.opentofu.org/hashicorp/kubernetes": "kubernetes", "registry.opentofu.org/oracle/oci": "oracle",
}

type schemaBlock struct {
	Attributes map[string]struct {
		Type       json.RawMessage `json:"type"`
		NestedType *schemaBlock    `json:"nested_type"`
	} `json:"attributes"`
	Blocks map[string]struct {
		Block schemaBlock `json:"block"`
	} `json:"block_types"`
}

// texts calls found with the path of every text attribute of a block, lists and objects included. A
// map has keys of the user's own, so nothing in it is named by the schema.
func (b schemaBlock) texts(t *testing.T, path []string, found func(path []string)) {
	t.Helper()
	var visit func(raw json.RawMessage, path []string)
	visit = func(raw json.RawMessage, path []string) {
		if string(raw) == `"string"` {
			found(path)
			return
		}
		var kind string
		var parts []json.RawMessage
		if raw[0] != '[' {
			return
		}
		if err := json.Unmarshal(raw, &parts); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(parts[0], &kind); err != nil {
			t.Fatal(err)
		}
		switch kind {
		case "list", "set":
			visit(parts[1], path)
		case "object":
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(parts[1], &fields); err != nil {
				t.Fatal(err)
			}
			for name, field := range fields {
				visit(field, append(slices.Clone(path), name))
			}
		}
	}
	for name, attribute := range b.Attributes {
		inner := append(slices.Clone(path), name)
		if attribute.NestedType != nil {
			attribute.NestedType.texts(t, inner, found)
		} else if len(attribute.Type) > 0 {
			visit(attribute.Type, inner)
		}
	}
	for name, block := range b.Blocks {
		block.Block.texts(t, append(slices.Clone(path), name), found)
	}
}

// TestNestedAttributes keeps nested.txt complete: it was derived for exactly the reference attributes
// the rules have, and every block that places a resource occurs in it. To derive it again, write the
// answers of "tofu providers schema -json", one file for each set of provider versions, into a
// directory and run this test with DIAGRAM_SCHEMAS=<directory> and -update. That also checks every
// resource type and attribute the rules name against the schemas.
func TestNestedAttributes(t *testing.T) {
	names := func(rules *providerRules) string {
		return "# " + rules.name + " " + strings.Join(slices.Sorted(maps.Keys(rules.references)), " ")
	}
	all := []*providerRules{&awsRules, &azureRules, &googleRules, &kubernetesRules, &oracleRules}
	if directory := os.Getenv("DIAGRAM_SCHEMAS"); directory != "" {
		paths := map[string]map[string]bool{}
		topLevel := map[string]bool{}
		files, err := filepath.Glob(filepath.Join(directory, "*.json"))
		if err != nil || len(files) == 0 {
			t.Fatalf("finding schemas: %v, %v", files, err)
		}
		for _, file := range files {
			raw, err := os.ReadFile(file) //nolint:gosec // named by the developer
			if err != nil {
				t.Fatal(err)
			}
			var answer struct {
				Providers map[string]struct {
					Resources map[string]struct {
						Block schemaBlock `json:"block"`
					} `json:"resource_schemas"`
				} `json:"provider_schemas"`
			}
			if err := json.Unmarshal(raw, &answer); err != nil {
				t.Fatal(err)
			}
			for source, provider := range answer.Providers {
				rules := all[slices.IndexFunc(all, func(rules *providerRules) bool { return rules.name == schemaNames[source] })]
				for resourceType, resource := range provider.Resources {
					key := rules.name + " " + resourceType
					topLevel[key] = true
					resource.Block.texts(t, nil, func(path []string) {
						name := path[len(path)-1]
						if len(path) == 1 {
							topLevel[key+" "+name] = true
							return
						}
						if rules.references[name] == nil && rules.references[path[len(path)-2]+"."+name] == nil {
							return
						}
						if paths[key] == nil {
							paths[key] = map[string]bool{}
						}
						paths[key][strings.Join(path, ".")] = true
					})
				}
			}
		}
		checkRuleNames(t, all, topLevel, paths)
		var text strings.Builder
		text.WriteString("# Written by TestNestedAttributes. The first lines are the reference attributes this was derived for.\n")
		for _, rules := range all {
			text.WriteString(names(rules) + "\n")
		}
		for _, key := range slices.Sorted(maps.Keys(paths)) {
			fmt.Fprintf(&text, "%s %s\n", key, strings.Join(slices.Sorted(maps.Keys(paths[key])), " "))
		}
		if *update {
			if err := os.WriteFile("nested.txt", []byte(text.String()), 0o600); err != nil {
				t.Fatal(err)
			}
			return
		}
		if text.String() != nestedText {
			t.Error("nested.txt differs from the schemas; run this test with -update")
		}
	}
	for _, rules := range all {
		if !strings.Contains(nestedText, "\n"+names(rules)+"\n") {
			t.Errorf("nested.txt was derived for other reference attributes than the %s rules have", rules.name)
		}
		blocks := map[string]bool{}
		for _, paths := range nestedAttributes()[rules.name] {
			for path := range paths {
				blocks[path[strings.LastIndex(path, ".")+1:]] = true
			}
		}
		for block := range rules.places {
			if !blocks[block] {
				t.Errorf("no %s resource has a block %s that names a network", rules.name, block)
			}
		}
	}
}

// checkRuleNames reports a resource type or a part's attribute in the rules that no schema has.
func checkRuleNames(t *testing.T, all []*providerRules, topLevel map[string]bool, nested map[string]map[string]bool) {
	t.Helper()
	for _, rules := range all {
		types := map[string]bool{}
		for _, group := range []map[string]bool{rules.networks, rules.subnets, rules.groups} {
			maps.Copy(types, group)
		}
		for name, targets := range rules.references {
			for _, target := range targets {
				types[target] = true
			}
			used := slices.ContainsFunc(slices.Collect(maps.Keys(topLevel)), func(key string) bool {
				return strings.HasPrefix(key, rules.name+" ") && strings.HasSuffix(key, " "+name)
			})
			for key, paths := range nested {
				for path := range paths {
					used = used || strings.HasPrefix(key, rules.name+" ") && strings.HasSuffix("."+path, "."+name)
				}
			}
			if !used && rules.parents == nil {
				t.Errorf("no %s resource has an attribute %s", rules.name, name)
			}
		}
		for part, attribute := range rules.parts {
			types[part] = true
			if parent, byID := rules.parents[part]; !topLevel[rules.name+" "+part+" "+attribute] && (!byID || parent.field != attribute) {
				t.Errorf("%s has no attribute %s", part, attribute)
			}
		}
		for resourceType := range types {
			if !topLevel[rules.name+" "+resourceType] {
				t.Errorf("the %s schemas have no resource %s", rules.name, resourceType)
			}
		}
	}
	for resourceType := range maps.Keys(outsideNetwork) {
		if !slices.ContainsFunc(all, func(rules *providerRules) bool { return topLevel[rules.name+" "+resourceType] }) {
			t.Errorf("no schema has the resource %s", resourceType)
		}
	}
}

// Each case is a nested attribute of a common resource, named as the provider's schema names it, and
// the resource it must lead to.
func TestNestedReferences(t *testing.T) {
	const (
		google = `provider["registry.opentofu.org/hashicorp/google"]`
		oracle = `provider["registry.opentofu.org/oracle/oci"]`
		arm    = "/subscriptions/s/resourceGroups/g/providers/x/"
	)
	for _, test := range []struct{ provider, kind, path, target string }{
		{awsProvider, "aws_s3_bucket_server_side_encryption_configuration", "rule.apply_server_side_encryption_by_default.kms_master_key_id", "aws_kms_key"},
		{awsProvider, "aws_s3_bucket", "server_side_encryption_configuration.rule.apply_server_side_encryption_by_default.kms_master_key_id", "aws_kms_key"},
		{awsProvider, "aws_s3_bucket_notification", "topic.topic_arn", "aws_sns_topic"},
		{awsProvider, "aws_lb", "access_logs.bucket", "aws_s3_bucket"},
		{awsProvider, "aws_instance", "root_block_device.kms_key_id", "aws_kms_key"},
		{awsProvider, "aws_launch_template", "block_device_mappings.ebs.kms_key_id", "aws_kms_key"},
		{awsProvider, "aws_opensearch_domain", "encrypt_at_rest.kms_key_id", "aws_kms_key"},
		{awsProvider, "aws_transfer_server", "endpoint_details.vpc_id", "aws_vpc"},
		{awsProvider, "aws_emr_cluster", "ec2_attributes.subnet_id", "aws_subnet"},
		{awsProvider, "aws_msk_cluster", "broker_node_group_info.security_groups", "aws_security_group"},
		{azureProvider, "azurerm_key_vault", "network_acls.virtual_network_subnet_ids", "azurerm_subnet"},
		{azureProvider, "azurerm_container_registry", "network_rule_set.virtual_network.subnet_id", "azurerm_subnet"},
		{azureProvider, "azurerm_eventhub_namespace", "network_rulesets.virtual_network_rule.subnet_id", "azurerm_subnet"},
		{azureProvider, "azurerm_kubernetes_cluster", "oms_agent.log_analytics_workspace_id", "azurerm_log_analytics_workspace"},
		{google, "google_cloud_run_v2_service", "template.service_account", "google_service_account"},
		{google, "google_cloud_run_v2_service", "template.vpc_access.network_interfaces.subnetwork", "google_compute_subnetwork"},
		{google, "google_cloudfunctions2_function", "service_config.service_account_email", "google_service_account"},
		{google, "google_cloudfunctions2_function", "build_config.source.storage_source.bucket", "google_storage_bucket"},
		{google, "google_pubsub_subscription", "push_config.oidc_token.service_account_email", "google_service_account"},
		{google, "google_composer_environment", "config.node_config.service_account", "google_service_account"},
		{google, "google_dataproc_cluster", "cluster_config.gce_cluster_config.subnetwork", "google_compute_subnetwork"},
		{oracle, "oci_containerengine_cluster", "endpoint_config.subnet_id", "oci_core_subnet"},
		{oracle, "oci_containerengine_node_pool", "node_config_details.placement_configs.subnet_id", "oci_core_subnet"},
		{oracle, "oci_core_instance_configuration", "instance_details.launch_details.create_vnic_details.nsg_ids", "oci_core_network_security_group"},
		{oracle, "oci_psql_db_system", "network_details.subnet_id", "oci_core_subnet"},
	} {
		t.Run(test.kind+" "+test.path, func(t *testing.T) {
			id := arm + "target"
			var value any = id
			path := strings.Split(test.path, ".")
			for i := len(path) - 1; i >= 0; i-- {
				value = []any{map[string]any{path[i]: value}}
			}
			attributes := value.([]any)[0].(map[string]any)
			attributes["id"] = arm + "source"
			graph := projectFacts(
				t, fact{kind: test.target, name: "target", provider: test.provider, attributes: map[string]any{"id": id}},
				fact{kind: test.kind, name: "source", provider: test.provider, attributes: attributes},
			)
			target := test.target + ".target"
			for _, node := range graph.Nodes {
				if node.Name == "source" && node.Parent == target {
					return
				}
			}
			if len(graph.InstanceEdges) != 1 || graph.InstanceEdges[0].Target != target {
				t.Fatalf("neither in %s nor a line to it: %+v", target, graph.InstanceEdges)
			}
		})
	}
}

// A firewall that admits a subnet, a target that runs in one and a template are not in it themselves.
func TestNestedSubnetsThatDoNotPlace(t *testing.T) {
	const google = `provider["registry.opentofu.org/hashicorp/google"]`
	const subnet = "/subscriptions/s/resourceGroups/g/providers/Microsoft.Network/virtualNetworks/v/subnets/a"
	nested := func(value any, path ...string) map[string]any {
		for i := len(path) - 1; i >= 0; i-- {
			value = []any{map[string]any{path[i]: value}}
		}
		return value.([]any)[0].(map[string]any)
	}
	for _, facts := range [][]fact{
		{
			{kind: "azurerm_subnet", name: "a", provider: azureProvider, attributes: map[string]any{"id": subnet}},
			{kind: "azurerm_container_registry", name: "source", provider: azureProvider, attributes: nested(subnet, "network_rule_set", "virtual_network", "subnet_id")},
		},
		{
			{kind: "azurerm_subnet", name: "a", provider: azureProvider, attributes: map[string]any{"id": subnet}},
			{kind: "azurerm_eventhub_namespace", name: "source", provider: azureProvider, attributes: nested(subnet, "network_rulesets", "virtual_network_rule", "subnet_id")},
		},
		{
			{kind: "aws_subnet", name: "a", attributes: map[string]any{"id": "s"}},
			{kind: "aws_cloudwatch_event_target", name: "source", attributes: nested("s", "ecs_target", "network_configuration", "subnets")},
		},
		{
			{kind: "google_compute_subnetwork", name: "a", provider: google, attributes: map[string]any{"id": "projects/p/regions/r/subnetworks/a"}},
			{kind: "google_compute_instance_template", name: "source", provider: google, attributes: nested("projects/p/regions/r/subnetworks/a", "network_interface", "subnetwork")},
		},
	} {
		t.Run(facts[1].kind, func(t *testing.T) {
			graph := projectFacts(t, facts...)
			for _, node := range graph.Nodes {
				if node.Name == "source" && node.Parent != "" {
					t.Errorf("placed in %s", node.Parent)
				}
			}
			if len(graph.InstanceEdges) != 1 {
				t.Errorf("want a line to the subnet, got %+v", graph.InstanceEdges)
			}
		})
	}
}
