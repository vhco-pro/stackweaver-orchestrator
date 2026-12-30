// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package workspacediagram

import (
	"encoding/json"
	"maps"
	"slices"
	"testing"

	"github.com/vhco-pro/stackgraph/pkg/mapping"
)

const (
	awsProvider   = `provider["registry.opentofu.org/hashicorp/aws"]`
	azureProvider = `provider["registry.opentofu.org/hashicorp/azurerm"]`
)

type fact struct {
	kind, name, provider string
	attributes           map[string]any
	sensitive, needs     []string
}

func projectFacts(t *testing.T, facts ...fact) Graph {
	t.Helper()
	var resources []map[string]any
	for _, fact := range facts {
		paths := [][]map[string]string{}
		for _, name := range fact.sensitive {
			paths = append(paths, []map[string]string{{"type": "get_attr", "value": name}})
		}
		if fact.provider == "" {
			fact.provider = awsProvider
		}
		resources = append(resources, map[string]any{
			"mode": "managed", "type": fact.kind, "name": fact.name, "provider": fact.provider,
			"instances": []map[string]any{{"attributes": fact.attributes, "sensitive_attributes": paths, "dependencies": fact.needs}},
		})
	}
	raw, err := json.Marshal(map[string]any{"version": 4, "resources": resources})
	if err != nil {
		t.Fatal(err)
	}
	registry, err := mapping.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	graph, err := Project(t.Context(), raw, registry)
	if err != nil {
		t.Fatal(err)
	}
	return graph
}

func TestPlaceFollowsWhatTheStateSays(t *testing.T) {
	type attributes = map[string]any
	network := []fact{
		{kind: "aws_vpc", name: "a", attributes: attributes{"id": "vpc-a"}},
		{kind: "aws_vpc", name: "b", attributes: attributes{"id": "vpc-b"}},
		{kind: "aws_subnet", name: "a1", attributes: attributes{"id": "subnet-a1", "vpc_id": "vpc-a"}},
		{kind: "aws_subnet", name: "a2", attributes: attributes{"id": "subnet-a2", "vpc_id": "vpc-a"}},
		{kind: "aws_subnet", name: "b1", attributes: attributes{"id": "subnet-b1", "vpc_id": "vpc-b"}},
		{kind: "aws_security_group", name: "a", attributes: attributes{"id": "sg-a", "vpc_id": "vpc-a"}},
		{kind: "aws_security_group", name: "b", attributes: attributes{"id": "sg-b", "vpc_id": "vpc-b"}},
	}
	for name, test := range map[string]struct {
		fact
		want string
	}{
		"one subnet":                        {fact{kind: "aws_instance", attributes: attributes{"subnet_id": "subnet-a1"}}, "aws_subnet.a1"},
		"two subnets":                       {fact{kind: "aws_lb", attributes: attributes{"subnets": []string{"subnet-a1", "subnet-a2"}}}, "aws_vpc.a"},
		"one known and one unknown subnet":  {fact{kind: "aws_lb", attributes: attributes{"subnets": []string{"subnet-a1", "subnet-x"}}}, "aws_vpc.a"},
		"subnets of two networks":           {fact{kind: "aws_lb", attributes: attributes{"subnets": []string{"subnet-a1", "subnet-b1"}}}, ""},
		"an unknown subnet":                 {fact{kind: "aws_instance", attributes: attributes{"subnet_id": "subnet-x"}}, ""},
		"subnets in a nested block":         {fact{kind: "aws_lambda_function", attributes: attributes{"vpc_config": []any{attributes{"subnet_ids": []string{"subnet-a1", "subnet-a2"}}}}}, "aws_vpc.a"},
		"only a security group":             {fact{kind: "aws_db_instance", attributes: attributes{"vpc_security_group_ids": []string{"sg-a"}}}, "aws_vpc.a"},
		"security groups of two networks":   {fact{kind: "aws_db_instance", attributes: attributes{"vpc_security_group_ids": []string{"sg-a", "sg-b"}}}, ""},
		"a network ACL of one subnet":       {fact{kind: "aws_network_acl", attributes: attributes{"vpc_id": "vpc-a", "subnet_ids": []string{"subnet-a1"}}}, "aws_vpc.a"},
		"a private zone beside its network": {fact{kind: "aws_route53_zone", attributes: attributes{"vpc": []any{attributes{"vpc_id": "vpc-a"}}}}, ""},
		"a sensitive attribute":             {fact{kind: "aws_instance", attributes: attributes{"subnet_id": "subnet-a1"}, sensitive: []string{"subnet_id"}}, ""},
		"tags and variables":                {fact{kind: "aws_lambda_function", attributes: attributes{"tags": attributes{"subnet_id": "subnet-a1"}, "tags_all": attributes{"vpc_id": "vpc-a"}, "environment": []any{attributes{"variables": attributes{"subnet_id": "subnet-a1"}}}}}, ""},
		"text in another attribute":         {fact{kind: "aws_instance", attributes: attributes{"user_data": "subnet-a1", "tags": attributes{"net": "subnet-a1"}}}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			test.name = "subject"
			graph := projectFacts(t, append(network, test.fact)...)
			for _, node := range graph.Nodes {
				if node.Name == "subject" && node.Parent != test.want {
					t.Fatalf("placed in %q; want %q", node.Parent, test.want)
				}
			}
		})
	}
}

func TestReferenceNamesExactlyOneResource(t *testing.T) {
	role := func(name, provider string) fact {
		return fact{kind: "aws_iam_role", name: name, provider: provider, attributes: map[string]any{"id": "app"}}
	}
	function := func(needs ...string) fact {
		return fact{kind: "aws_lambda_function", name: "f", attributes: map[string]any{"role": "app"}, needs: needs}
	}
	other := awsProvider + ".other"
	for name, test := range map[string]struct {
		facts []fact
		want  string
	}{
		"one role":                            {[]fact{role("a", ""), function()}, "aws_iam_role.a"},
		"two roles with one name":             {[]fact{role("a", ""), role("b", ""), function()}, ""},
		"the role of the same account":        {[]fact{role("a", ""), role("b", other), function()}, "aws_iam_role.a"},
		"a role of another account":           {[]fact{role("b", other), function()}, ""},
		"a role of another account it needs":  {[]fact{role("b", other), function("aws_iam_role.b")}, "aws_iam_role.b"},
		"a role whose name is sensitive":      {[]fact{{kind: "aws_iam_role", name: "a", attributes: map[string]any{"id": "app"}, sensitive: []string{"id"}}, function()}, ""},
		"a sensitive value equal to the name": {[]fact{role("a", ""), {kind: "aws_lambda_function", name: "f", attributes: map[string]any{"role": "app"}, sensitive: []string{"role"}}}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			got := ""
			for _, link := range projectFacts(t, test.facts...).InstanceEdges {
				if link.Kind == "reference" {
					got = link.Target
				}
			}
			if got != test.want {
				t.Fatalf("reference to %q; want %q", got, test.want)
			}
		})
	}
}

// A machine of one resource group can use a subnet of another. The network is drawn in its own
// group, so the machine cannot be drawn in the subnet.
func TestAzureMachineStaysInItsResourceGroup(t *testing.T) {
	const network, app = "/subscriptions/s/resourceGroups/network", "/subscriptions/s/resourceGroups/app"
	const subnet = network + "/providers/Microsoft.Network/virtualNetworks/main/subnets/web"
	graph := projectFacts(
		t,
		fact{kind: "azurerm_resource_group", name: "network", provider: azureProvider, attributes: map[string]any{"id": network}},
		fact{kind: "azurerm_resource_group", name: "app", provider: azureProvider, attributes: map[string]any{"id": app}},
		fact{kind: "azurerm_virtual_network", name: "main", provider: azureProvider, attributes: map[string]any{"id": network + "/providers/Microsoft.Network/virtualNetworks/main"}},
		fact{kind: "azurerm_subnet", name: "web", provider: azureProvider, attributes: map[string]any{"id": subnet}},
		// Azure answers with ids in another case than it was given.
		fact{kind: "azurerm_network_interface", name: "web", provider: azureProvider, attributes: map[string]any{
			"id": "/subscriptions/s/resourcegroups/APP/providers/Microsoft.Network/networkInterfaces/web", "ip_configuration": []any{map[string]any{"subnet_id": subnet}},
		}},
	)
	for _, node := range graph.Nodes {
		if node.Type == "azurerm_network_interface" && node.Parent != "azurerm_resource_group.app" {
			t.Fatalf("placed in %q", node.Parent)
		}
	}
	if len(graph.InstanceEdges) != 1 || graph.InstanceEdges[0].Target != "azurerm_subnet.web" {
		t.Fatalf("want one line to the subnet, got %+v", graph.InstanceEdges)
	}
}

func TestTypeLabel(t *testing.T) {
	for resourceType, want := range map[string]string{
		"aws_internet_gateway": "Internet gateway", "aws_nat_gateway": "NAT gateway", "aws_instance": "EC2 instance",
		"aws_db_subnet_group": "DB subnet group", "aws_s3_bucket": "S3 bucket", "azurerm_lb": "Load balancer",
		"azurerm_linux_virtual_machine": "Linux virtual machine", "kubernetes_config_map_v1": "Config map",
		"oci_core_vcn": "VCN", "random_password": "Random password", "terraform_data": "Terraform data", "acme": "Acme",
	} {
		if got := typeLabel(resourceType); got != want {
			t.Errorf("%s is %q; want %q", resourceType, got, want)
		}
	}
}

func TestSensitiveAttributes(t *testing.T) {
	const get = `{"type":"get_attr","value":"role"}`
	for raw, want := range map[string]string{
		"null": "aws_iam_role.a", "[]": "aws_iam_role.a", `[[{"type":"get_attr","value":"handler"}]]`: "aws_iam_role.a",
		"[[" + get + "]]": "", `[[` + get + `,{"type":"index","value":0}]]`: "",
		// An empty path marks the whole resource, and a mark that cannot be read may mark anything.
		"[[]]": "", `{"role":true}`: "", `"role"`: "", `[[{"type":"index","value":0}]]`: "", `[["role"]]`: "",
	} {
		function := `{"attributes":{"role":"app"},"sensitive_attributes":` + raw + `}`
		registry, err := mapping.LoadEmbedded()
		if err != nil {
			t.Fatal(err)
		}
		graph, err := Project(t.Context(), []byte(hostile(
			awsResource("aws_iam_role", "a", `{"attributes":{"id":"app"}}`), awsResource("aws_lambda_function", "f", function),
		)), registry)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		if len(graph.InstanceEdges) > 0 {
			got = graph.InstanceEdges[0].Target
		}
		if got != want {
			t.Errorf("marked %s: a reference to %q; want %q", raw, got, want)
		}
	}
}

func TestTagsAreNotReferences(t *testing.T) {
	graph := projectFacts(
		t,
		fact{kind: "aws_iam_role", name: "web", attributes: map[string]any{"id": "web"}},
		fact{kind: "aws_s3_bucket", name: "b", attributes: map[string]any{"id": "b", "tags": map[string]any{"role": "web"}, "tags_all": map[string]any{"role": "web"}}},
	)
	if len(graph.InstanceEdges) != 0 {
		t.Fatalf("a tag became a line: %+v", graph.InstanceEdges)
	}
}

func TestUnusedLookupsMakeNoBox(t *testing.T) {
	state := func(more string) string {
		return `{"version":4,"resources":[
			{"mode":"data","type":"aws_vpc","name":"v","provider":"provider[\"registry.opentofu.org/hashicorp/aws\"]","instances":[{"index_key":"k","attributes":{"id":"vpc-1"}}]},
			{"mode":"data","type":"aws_subnet","name":"s","provider":"provider[\"registry.opentofu.org/hashicorp/aws\"]","instances":[{"attributes":{"id":"subnet-1","vpc_id":"vpc-1"}}]}` + more + `]}`
	}
	registry, err := mapping.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	for more, want := range map[string]bool{"": false, "," + awsResource("aws_instance", "i", `{"attributes":{"subnet_id":"subnet-1"}}`): true} {
		graph, err := Project(t.Context(), []byte(state(more)), registry)
		if err != nil {
			t.Fatal(err)
		}
		known := map[string]bool{"": true}
		for _, node := range graph.Nodes {
			known[node.ID] = true
			if node.Mode == "data" && node.Group != want {
				t.Errorf("used %t: %s is a box: %t", want, node.ID, node.Group)
			}
		}
		for _, node := range graph.Nodes {
			if !known[node.Parent] {
				t.Errorf("%s lies in %q, which is not in the graph", node.ID, node.Parent)
			}
		}
	}
}

func TestLinksLeaveOutWhatOthersLeadTo(t *testing.T) {
	data := func(name string, needs ...string) fact {
		return fact{kind: "terraform_data", name: name, provider: `provider["terraform.io/builtin/terraform"]`, needs: needs}
	}
	graph := projectFacts(
		t, data("a"), data("b", "terraform_data.a"), data("c", "terraform_data.a", "terraform_data.b"),
	)
	got := map[string]bool{}
	for _, link := range graph.InstanceEdges {
		got[link.Source+" "+link.Target] = true
	}
	if len(got) != 2 || !got["terraform_data.b terraform_data.a"] || !got["terraform_data.c terraform_data.b"] {
		t.Fatalf("want b to a and c to b only, got %v", got)
	}
}

func TestIndirectTreatsALoopAsOneNode(t *testing.T) {
	// 0 leads to 1 and 3; 1 and 2 lead to each other; 2 leads to 3.
	further := indirect([][]int{{1, 3}, {2}, {1, 3}, nil})
	for node, want := range [][]int{{3}, nil, nil, nil} {
		for target := range 4 {
			if got := further[node].has(target); got != slices.Contains(want, target) {
				t.Errorf("%d to %d in more than one step is %t", node, target, got)
			}
		}
	}
}

// A function uses a role and a bucket, and the role's policy names the bucket. The policy is folded
// into the role, so the drawn path already leads from the function over the role to the bucket.
func TestFoldedPathsImplyDependencies(t *testing.T) {
	facts := []fact{
		{kind: "aws_iam_role", name: "r", attributes: map[string]any{"id": "r"}},
		{kind: "aws_s3_bucket", name: "b", attributes: map[string]any{"id": "b"}},
		{kind: "aws_iam_role_policy", name: "p", attributes: map[string]any{"id": "r:p", "role": "r"}, needs: []string{"aws_iam_role.r", "aws_s3_bucket.b"}},
		{kind: "aws_lambda_function", name: "f", attributes: map[string]any{"role": "r"}, needs: []string{"aws_iam_role.r", "aws_s3_bucket.b"}},
	}
	implied := map[string]bool{}
	for _, edge := range projectFacts(t, facts...).Edges {
		implied[edge.Source+" "+edge.Target] = edge.Implied
	}
	want := map[string]bool{
		"aws_lambda_function.f aws_iam_role.r": false, "aws_lambda_function.f aws_s3_bucket.b": true,
		"aws_iam_role_policy.p + aws_iam_role.r aws_iam_role.r": false, "aws_iam_role_policy.p + aws_iam_role.r aws_s3_bucket.b": false,
	}
	if !maps.Equal(implied, want) {
		t.Fatalf("got %v, want %v", implied, want)
	}
}

// Two groups admit each other through folded rules, and both need the log group. Neither line may go:
// each would be implied only by the other.
func TestLoopsOfFoldedPartsKeepTheirLines(t *testing.T) {
	facts := []fact{
		{kind: "aws_cloudwatch_log_group", name: "l", attributes: map[string]any{"id": "l"}},
		{kind: "aws_security_group", name: "a", attributes: map[string]any{"id": "sg-a"}, needs: []string{"aws_cloudwatch_log_group.l"}},
		{kind: "aws_security_group", name: "b", attributes: map[string]any{"id": "sg-b"}, needs: []string{"aws_cloudwatch_log_group.l"}},
		{kind: "aws_security_group_rule", name: "ab", attributes: map[string]any{"id": "ab", "security_group_id": "sg-a", "source_security_group_id": "sg-b"}},
		{kind: "aws_security_group_rule", name: "ba", attributes: map[string]any{"id": "ba", "security_group_id": "sg-b", "source_security_group_id": "sg-a"}},
	}
	for _, edge := range projectFacts(t, facts...).Edges {
		if edge.Implied {
			t.Errorf("%s to %s is taken as implied", edge.Source, edge.Target)
		}
	}
}
