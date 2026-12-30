// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package workspacediagram

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/vhco-pro/stackgraph/pkg/icons"
	"github.com/vhco-pro/stackgraph/pkg/mapping"
)

var update = flag.Bool("update", false, "write the graphs of the state fixtures for the frontend and the docs pictures")

// graphDir holds the graph of every state fixture. The frontend tests lay them out and the docs
// pictures show them, so neither can drift from what this package makes of a state.
const graphDir = "../../../../../../../frontend/src/components/workspace-diagram/fixtures"

func fixture(t *testing.T, name string) (graph struct {
	Nodes []struct {
		ID, Label, Parent, PartOf string
		Group                     bool
		Instances                 []string
	}
	Edges []Edge
},
) {
	t.Helper()
	if err := json.Unmarshal(projected(t, name), &graph); err != nil {
		t.Fatal(err)
	}
	return graph
}

func projected(t *testing.T, name string) []byte {
	t.Helper()
	registry, err := mapping.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	state, err := os.ReadFile(filepath.Join("testdata", "states", name+".json")) //nolint:gosec // a committed fixture
	if err != nil {
		t.Fatal(err)
	}
	projection, err := Project(t.Context(), state, registry)
	if err != nil {
		t.Fatal(err)
	}
	out, err := json.MarshalIndent(projection, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	return append(out, '\n')
}

// outside is the place of a resource the state puts in no box.
const outside = ""

type expectation struct {
	// inside is the box of every resource that is not a part, by instance address.
	inside map[string]string
	// parts is the resource each part belongs to, by the first instance of the part's card.
	parts map[string]string
	// lines are the references as drawn: a part's line starts or ends at the resource it belongs to.
	// "a -> b" names cards without the box they lie in, except where that tells two cards apart.
	lines []string
	// ordering are recorded dependencies no reference explains.
	ordering []string
	// absent are recorded dependencies that would name an instance the resource does not use.
	absent []string
}

func check(t *testing.T, name string, want expectation) {
	t.Helper()
	graph := fixture(t, name)
	inside, parts := map[string]string{}, map[string]string{}
	owner := map[string]string{}
	for _, node := range graph.Nodes {
		owner[node.ID] = node.ID
		if node.PartOf != "" {
			owner[node.ID] = node.PartOf
			for _, address := range node.Instances {
				parts[address] = node.PartOf
			}
			continue
		}
		for _, address := range node.Instances {
			inside[address] = node.Parent
		}
	}
	drawn := map[string]map[string]bool{"reference": {}, "ordering": {}}
	for _, edge := range graph.Edges {
		if source, target := owner[edge.Source], owner[edge.Target]; source != target {
			drawn[edge.Kind][source+" -> "+target] = true
		}
	}
	compareMaps(t, "inside", inside, want.inside)
	compareMaps(t, "part of", parts, want.parts)
	slices.Sort(want.lines)
	compareLines(t, "line", slices.Sorted(maps.Keys(drawn["reference"])), want.lines)
	for _, line := range want.ordering {
		if !drawn["ordering"][line] {
			t.Errorf("missing recorded dependency %s", line)
		}
	}
	for _, line := range want.absent {
		if drawn["ordering"][line] {
			t.Errorf("unexpected recorded dependency %s", line)
		}
	}
}

func compareMaps(t *testing.T, what string, got, want map[string]string) {
	t.Helper()
	for _, address := range slices.Sorted(maps.Keys(want)) {
		if box, found := got[address]; !found {
			t.Errorf("%s has no %q entry; want %q", address, what, want[address])
		} else if box != want[address] {
			t.Errorf("%s: %s %q; want %q", address, what, box, want[address])
		}
	}
	for _, address := range slices.Sorted(maps.Keys(got)) {
		if _, found := want[address]; !found {
			t.Errorf("%s: unexpected %s %q", address, what, got[address])
		}
	}
}

func compareLines(t *testing.T, what string, got, want []string) {
	t.Helper()
	for _, line := range want {
		if !slices.Contains(got, line) {
			t.Errorf("missing %s %s", what, line)
		}
	}
	for _, line := range got {
		if !slices.Contains(want, line) {
			t.Errorf("unexpected %s %s", what, line)
		}
	}
}

func TestAWSNetwork(t *testing.T) {
	const (
		vpc      = "aws_vpc.main"
		public0  = "aws_subnet.public[0]"
		public1  = "aws_subnet.public[1]"
		private0 = "aws_subnet.private[0]"
		private1 = "aws_subnet.private[1]"
		igw      = "aws_internet_gateway.main → " + vpc
		nat      = "aws_nat_gateway.main → " + public0
		rtPublic = "aws_route_table.public → " + vpc
		rtPriv   = "aws_route_table.private → " + vpc
		sgALB    = "aws_security_group.alb → " + vpc
		sgWeb    = "aws_security_group.web → " + vpc
		sgDB     = "aws_security_group.database → " + vpc
		lb       = "aws_lb.web → " + vpc
		tg       = "aws_lb_target_group.web → " + vpc
		web0     = "aws_instance.web → " + private0
		web1     = "aws_instance.web → " + private1
		group    = "aws_db_subnet_group.main → " + vpc
		db       = "aws_db_instance.main → " + vpc
		role     = "aws_iam_role.web"
		bucket   = "aws_s3_bucket.assets"
	)
	check(t, "aws-network", expectation{
		inside: map[string]string{
			vpc: outside, public0: vpc, public1: vpc, private0: vpc, private1: vpc,
			"aws_internet_gateway.main":   vpc,
			"aws_nat_gateway.main":        public0,
			"aws_route_table.public":      vpc,
			"aws_route_table.private":     vpc,
			"aws_security_group.alb":      vpc,
			"aws_security_group.web":      vpc,
			"aws_security_group.database": vpc,
			// Two subnets: in the network they share, not in the first of them.
			"aws_lb.web":               vpc,
			"aws_lb_target_group.web":  vpc,
			"aws_instance.web[0]":      private0,
			"aws_instance.web[1]":      private1,
			"aws_db_subnet_group.main": vpc,
			// Through its subnet group.
			"aws_db_instance.main": vpc,
			// Not in any network.
			"aws_eip.nat": outside, role: outside, bucket: outside,
			"data.aws_availability_zones.available": outside,
			"data.aws_iam_policy_document.assume":   outside,
		},
		parts: map[string]string{
			"aws_route.internet":                           rtPublic,
			"aws_route.nat":                                rtPriv,
			"aws_route_table_association.public[0]":        rtPublic,
			"aws_route_table_association.public[1]":        rtPublic,
			"aws_route_table_association.private[0]":       rtPriv,
			"aws_route_table_association.private[1]":       rtPriv,
			"aws_vpc_security_group_ingress_rule.https":    sgALB,
			"aws_vpc_security_group_ingress_rule.web":      sgWeb,
			"aws_vpc_security_group_ingress_rule.database": sgDB,
			"aws_lb_listener.http":                         lb,
			"aws_lb_target_group_attachment.web[0]":        tg,
			"aws_lb_target_group_attachment.web[1]":        tg,
			"aws_iam_role_policy.assets":                   role,
			"aws_iam_instance_profile.web":                 role,
			"aws_s3_bucket_versioning.assets":              bucket,
			"aws_s3_bucket_public_access_block.assets":     bucket,
		},
		lines: []string{
			nat + " -> aws_eip.nat",
			rtPublic + " -> " + igw, rtPublic + " -> " + public0, rtPublic + " -> " + public1,
			rtPriv + " -> " + nat, rtPriv + " -> " + private0, rtPriv + " -> " + private1,
			lb + " -> " + sgALB, lb + " -> " + public0, lb + " -> " + public1, lb + " -> " + tg,
			tg + " -> " + web0, tg + " -> " + web1,
			web0 + " -> " + sgWeb, web1 + " -> " + sgWeb, web0 + " -> " + role, web1 + " -> " + role,
			sgWeb + " -> " + sgALB, sgDB + " -> " + sgWeb,
			db + " -> " + group, db + " -> " + sgDB, group + " -> " + private0, group + " -> " + private1,
		},
		ordering: []string{nat + " -> " + igw, role + " -> " + bucket},
		// The route goes through the NAT gateway in the first public subnet.
		absent: []string{rtPriv + " -> " + public1, tg + " -> " + "aws_instance.web"},
	})
}

func TestAWSModules(t *testing.T) {
	want := expectation{inside: map[string]string{}, parts: map[string]string{}}
	for _, name := range []string{"production", "staging"} {
		network, app := fmt.Sprintf("module.network[%q].", name), fmt.Sprintf("module.app[%q].", name)
		vpc := network + "aws_vpc.this"
		in := func(address, box string) string {
			want.inside[address] = box
			if box == outside {
				return address
			}
			return address + " → " + box
		}
		line := func(source string, targets ...string) {
			for _, target := range targets {
				want.lines = append(want.lines, source+" -> "+target)
			}
		}
		want.inside[vpc] = outside
		var public, private []string
		for _, zone := range []string{"eu-west-1a", "eu-west-1b"} {
			public = append(public, fmt.Sprintf("%saws_subnet.public[%q]", network, zone))
			private = append(private, fmt.Sprintf("%saws_subnet.private[%q]", network, zone))
		}
		for _, subnet := range slices.Concat(public, private) {
			want.inside[subnet] = vpc
		}
		igw := in(network+"aws_internet_gateway.this", vpc)
		eip := in(network+"aws_eip.nat", outside)
		nat := in(network+"aws_nat_gateway.this", public[0])
		rtPublic, rtPrivate := in(network+"aws_route_table.public", vpc), in(network+"aws_route_table.private", vpc)
		for i, zone := range []string{"eu-west-1a", "eu-west-1b"} {
			want.parts[fmt.Sprintf("%saws_route_table_association.public[%q]", network, zone)] = rtPublic
			want.parts[fmt.Sprintf("%saws_route_table_association.private[%q]", network, zone)] = rtPrivate
			line(rtPublic, public[i])
			line(rtPrivate, private[i])
		}
		line(rtPublic, igw)
		line(rtPrivate, nat)
		line(nat, eip)
		sgALB, sgWeb, sgDB := in(app+"aws_security_group.alb", vpc), in(app+"aws_security_group.web", vpc), in(app+"aws_security_group.database", vpc)
		lb, tg := in(app+"aws_lb.web", vpc), in(app+"aws_lb_target_group.web", vpc)
		role := in(app+"aws_iam_role.web", outside)
		// A launch template is a description of machines; it lies in no network.
		template := in(app+"aws_launch_template.web", outside)
		scaling := in(app+"aws_autoscaling_group.web", vpc)
		group, db := in(app+"aws_db_subnet_group.this", vpc), in(app+"aws_db_instance.this", vpc)
		in(app+"aws_s3_bucket.assets", outside)
		want.parts[app+"aws_lb_listener.http"] = lb
		want.parts[app+"aws_iam_instance_profile.web"] = role
		line(lb, sgALB, tg, public[0], public[1])
		line(sgWeb, sgALB)
		line(sgDB, sgWeb)
		line(template, sgWeb, role)
		line(scaling, template, tg, private[0], private[1])
		line(group, private...)
		line(db, group, sgDB)
		want.ordering = append(want.ordering, nat+" -> "+igw)
	}
	check(t, "aws-modules", want)
}

func TestAWSServices(t *testing.T) {
	want := expectation{inside: map[string]string{}, parts: map[string]string{}}
	in := func(address, box string) string {
		want.inside[address] = box
		if box == outside {
			return address
		}
		return address + " → " + box
	}
	line := func(source string, targets ...string) {
		for _, target := range targets {
			want.lines = append(want.lines, source+" -> "+target)
		}
	}
	type network struct {
		vpc, lb, albGroup, cluster string
		private, data              []string
	}
	zones := []string{"eu-west-1a", "eu-west-1b"}
	networks := map[string]network{}
	for _, name := range []string{"production", "staging", "shared"} {
		module := fmt.Sprintf("module.network[%q].", name)
		vpc := module + "aws_vpc.this"
		want.inside[vpc] = outside
		tier := map[string][]string{}
		for _, zone := range zones {
			for _, kind := range []string{"public", "private", "data"} {
				subnet := fmt.Sprintf("%saws_subnet.%s[%q]", module, kind, zone)
				want.inside[subnet] = vpc
				tier[kind] = append(tier[kind], subnet)
			}
		}
		igw, endpoint := in(module+"aws_internet_gateway.this", vpc), in(module+"aws_vpc_endpoint.s3", vpc)
		// The private route tables, one per zone, share a card, and so do the two addresses.
		public, private := in(module+"aws_route_table.public", vpc), module+"aws_route_table.private → "+vpc
		eip := module + "aws_eip.nat"
		want.parts[module+"aws_route.public"] = public
		line(public, igw)
		for i, zone := range zones {
			key := fmt.Sprintf("[%q]", zone)
			want.inside[module+"aws_route_table.private"+key] = vpc
			want.inside[eip+key] = outside
			want.inside[module+"aws_nat_gateway.this"+key] = tier["public"][i]
			nat := module + "aws_nat_gateway.this → " + tier["public"][i]
			want.parts[module+"aws_route.private"+key] = private
			want.parts[module+"aws_route_table_association.public"+key] = public
			want.parts[module+"aws_route_table_association.private"+key] = private
			line(nat, eip)
			line(private, nat, tier["private"][i])
			line(public, tier["public"][i])
			want.ordering = append(want.ordering, nat+" -> "+igw)
		}
		line(endpoint, private)
		lb, group := in(module+"aws_lb.public", vpc), in(module+"aws_security_group.alb", vpc)
		line(lb, append(tier["public"], group)...)
		networks[name] = network{vpc, lb, group, in(module+"aws_ecs_cluster.this", outside), tier["private"], tier["data"]}
	}
	// A peering joins two networks and lies in neither.
	peering := "aws_vpc_peering_connection.shared"
	for _, name := range []string{"production", "staging"} {
		in(fmt.Sprintf("%s[%q]", peering, name), outside)
		line(peering, networks[name].vpc)
	}
	line(peering, networks["shared"].vpc)
	key, zone := in("aws_kms_key.data", outside), in("aws_route53_zone.public", outside)
	want.parts["aws_kms_alias.data"] = key
	topic, queue := in("aws_sns_topic.alerts", outside), in("aws_sqs_queue.alerts", outside)
	want.parts["aws_sns_topic_subscription.alerts"] = topic
	notify, role := in("aws_lambda_function.notify", outside), in("aws_iam_role.notify", outside)
	want.parts["aws_lambda_event_source_mapping.notify"] = notify
	line(topic, queue)
	line(notify, queue, role)
	in("data.archive_file.notify", outside)
	for _, repository := range []string{"orders", "payments", "catalog"} {
		in(fmt.Sprintf("aws_ecr_repository.service[%q]", repository), outside)
		for _, environment := range []string{"production", "staging"} {
			module, lies := fmt.Sprintf("module.service[%q].", environment+"-"+repository), networks[environment]
			group, database := in(module+"aws_security_group.service", lies.vpc), in(module+"aws_security_group.database", lies.vpc)
			want.parts[module+"aws_vpc_security_group_ingress_rule.service"] = group
			want.parts[module+"aws_vpc_security_group_ingress_rule.database"] = database
			line(group, lies.albGroup)
			line(database, group)
			target := in(module+"aws_lb_target_group.service", lies.vpc)
			// The listener is part of the load balancer another module made.
			want.parts[module+"aws_lb_listener.service"] = lies.lb
			line(lies.lb, target)
			want.parts[module+"aws_route53_record.service"] = zone
			role, bucket := in(module+"aws_iam_role.task", outside), in(module+"aws_s3_bucket.files", outside)
			want.parts[module+"aws_iam_role_policy.task"] = role
			logs, task := in(module+"aws_cloudwatch_log_group.service", outside), in(module+"aws_ecs_task_definition.service", outside)
			line(task, role)
			want.ordering = append(want.ordering, role+" -> "+bucket, task+" -> "+logs, task+" -> aws_ecr_repository.service")
			service := in(module+"aws_ecs_service.service", lies.vpc)
			line(service, append([]string{lies.cluster, task, group, target}, lies.private...)...)
			subnets, db := in(module+"aws_db_subnet_group.service", lies.vpc), in(module+"aws_db_instance.service", lies.vpc)
			line(subnets, lies.data...)
			line(db, subnets, database, key)
		}
	}
	check(t, "aws-services", want)
}

// A state that adds to a network, a zone, a role and a group it only looks up. Its tags and variables
// use words that are reference attributes elsewhere, two groups admit each other, and one module uses
// another.
func TestAWSExisting(t *testing.T) {
	const (
		vpc     = "data.aws_vpc.company"
		subnet  = "data.aws_subnet.app"
		zone    = "data.aws_route53_zone.company"
		ingress = "data.aws_security_group.ingress → " + vpc
		company = "data.aws_iam_role.company"
		logs    = "aws_cloudwatch_log_group.network"
		app     = "aws_security_group.app → " + vpc
		cache   = "aws_security_group.cache → " + vpc
		machine = "aws_instance.app → " + subnet
		key     = "module.storage.aws_kms_key.this"
		bucket  = "module.storage.aws_s3_bucket.documents"
		role    = "module.worker.aws_iam_role.worker"
		worker  = "module.worker.aws_lambda_function.worker"
		rule    = "aws_vpc_security_group_ingress_rule.https → " + vpc
		policy  = "aws_iam_role_policy.read"
		record  = "aws_route53_record.app"
	)
	check(t, "aws-existing", expectation{
		inside: map[string]string{
			vpc: outside, subnet: vpc, "data.aws_subnet.unused": vpc, zone: outside, company: outside, logs: outside,
			"data.aws_security_group.ingress": vpc, "aws_security_group.app": vpc, "aws_security_group.cache": vpc,
			"aws_instance.app": subnet, key: outside, bucket: outside, role: outside, worker: outside,
			// What the state adds to a looked-up resource is a card of its own.
			"aws_vpc_security_group_ingress_rule.https": vpc, policy: outside, record: outside,
		},
		parts: map[string]string{
			"aws_vpc_security_group_ingress_rule.app":   app,
			"aws_vpc_security_group_ingress_rule.cache": cache,
		},
		lines: []string{
			app + " -> " + cache, cache + " -> " + app, machine + " -> " + app, machine + " -> " + ingress,
			worker + " -> " + role, worker + " -> " + key,
			rule + " -> " + ingress, policy + " -> " + company, record + " -> " + zone,
		},
		ordering: []string{app + " -> " + logs, cache + " -> " + logs, record + " -> " + machine, worker + " -> " + bucket},
		absent:   []string{machine + " -> " + logs},
	})
}

func TestAzureNetwork(t *testing.T) {
	const (
		rg      = "azurerm_resource_group.orders"
		vnet    = "azurerm_virtual_network.main"
		web     = "azurerm_subnet.web"
		data    = "azurerm_subnet.data"
		nsg     = "azurerm_network_security_group.web → " + rg
		ip      = "azurerm_public_ip.web → " + rg
		lb      = "azurerm_lb.web → " + rg
		nic     = "azurerm_network_interface.web → " + web
		vm      = "azurerm_linux_virtual_machine.web → " + web
		disk    = "azurerm_managed_disk.web → " + rg
		storage = "azurerm_storage_account.orders → " + rg
	)
	check(t, "azure-network", expectation{
		inside: map[string]string{
			rg: outside, vnet: rg, web: vnet, data: vnet,
			"azurerm_network_security_group.web": rg,
			"azurerm_public_ip.web":              rg,
			"azurerm_lb.web":                     rg,
			"azurerm_network_interface.web[0]":   web,
			"azurerm_network_interface.web[1]":   web,
			// Through its network interface.
			"azurerm_linux_virtual_machine.web[0]": web,
			"azurerm_linux_virtual_machine.web[1]": web,
			"azurerm_managed_disk.web[0]":          rg,
			"azurerm_managed_disk.web[1]":          rg,
			// Its firewall admits a subnet; the account is not in it.
			"azurerm_storage_account.orders": rg,
		},
		parts: map[string]string{
			"azurerm_network_security_rule.https":                               nsg,
			"azurerm_subnet_network_security_group_association.web":             nsg,
			"azurerm_lb_backend_address_pool.web":                               lb,
			"azurerm_network_interface_backend_address_pool_association.web[0]": lb,
			"azurerm_network_interface_backend_address_pool_association.web[1]": lb,
			"azurerm_virtual_machine_data_disk_attachment.web[0]":               vm,
			"azurerm_virtual_machine_data_disk_attachment.web[1]":               vm,
			"azurerm_storage_container.exports":                                 storage,
		},
		lines: []string{
			nsg + " -> " + web, lb + " -> " + ip, lb + " -> " + nic, vm + " -> " + nic, vm + " -> " + disk,
			storage + " -> " + data,
		},
	})
}

func TestNoNetwork(t *testing.T) {
	const function = "aws_lambda_function.report"
	check(t, "no-network", expectation{
		inside: map[string]string{
			function: outside, "aws_iam_role.report": outside, "aws_s3_bucket.reports": outside, "random_password.api": outside,
		},
		lines:    []string{function + " -> aws_iam_role.report"},
		ordering: []string{function + " -> aws_s3_bucket.reports", function + " -> random_password.api"},
	})
}

func TestGoogleNetwork(t *testing.T) {
	const (
		network = "google_compute_network.shop"
		subnet  = "google_compute_subnetwork.web"
		account = "google_service_account.web"
		sql     = "google_sql_database_instance.shop"
	)
	check(t, "google-network", expectation{
		inside: map[string]string{
			network: outside, subnet: network, account: outside,
			"google_compute_firewall.web":          network,
			"google_compute_router.shop":           network,
			`google_compute_instance.web["blue"]`:  subnet,
			`google_compute_instance.web["green"]`: subnet,
			// Reached over a peering, so beside the network.
			sql: outside, "google_storage_bucket.assets": outside,
		},
		parts: map[string]string{
			"google_compute_router_nat.shop":          "google_compute_router.shop → " + network,
			"google_sql_database.orders":              sql,
			"google_storage_bucket_iam_member.assets": "google_storage_bucket.assets",
		},
		lines: []string{
			"google_compute_instance.web → " + subnet + " -> " + account,
			sql + " -> " + network, "google_storage_bucket.assets -> " + account,
		},
	})
}

func TestKubernetes(t *testing.T) {
	const namespace = "kubernetes_namespace_v1.shop"
	in := func(address string) string { return address + " → " + namespace }
	check(t, "kubernetes", expectation{
		inside: map[string]string{
			namespace: outside, "kubernetes_cluster_role_v1.reader": outside,
			"kubernetes_config_map_v1.shop": namespace, "kubernetes_deployment_v1.web": namespace,
			"kubernetes_service_v1.web": namespace, "kubernetes_ingress_v1.web": namespace,
		},
		ordering: []string{
			in("kubernetes_deployment_v1.web") + " -> " + in("kubernetes_config_map_v1.shop"),
			in("kubernetes_service_v1.web") + " -> " + in("kubernetes_deployment_v1.web"),
			in("kubernetes_ingress_v1.web") + " -> " + in("kubernetes_service_v1.web"),
		},
	})
}

// TestFixtureGraphs keeps the graphs the frontend tests and the docs pictures use equal to what this
// package makes of the state fixtures. Write them with: go test ./... -run TestFixtureGraphs -update
func TestFixtureGraphs(t *testing.T) {
	if _, err := os.Stat(graphDir); errors.Is(err, fs.ErrNotExist) {
		t.Skip("this checkout has no frontend")
	}
	states, err := filepath.Glob(filepath.Join("testdata", "states", "*.json"))
	if err != nil || len(states) == 0 {
		t.Fatalf("finding state fixtures: %v, %v", states, err)
	}
	for _, state := range states {
		name := strings.TrimSuffix(filepath.Base(state), ".json")
		path := filepath.Join(graphDir, name+".json")
		want := projected(t, name)
		if *update {
			if err := os.WriteFile(path, want, 0o600); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := os.ReadFile(path) //nolint:gosec // a committed fixture
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Errorf("%s differs from the graph of its state; run this test with -update", path)
		}
	}
}

// iconDir holds one folder of icons per cloud provider. Its README names their sources and terms.
const iconDir = "../../../../../../../frontend/src/assets/cloud"

// TestIconFiles keeps the frontend's icons equal to the ones the resource mappings name. A provider
// without a folder is drawn with the generic icons.
func TestIconFiles(t *testing.T) {
	if _, err := os.Stat(iconDir); errors.Is(err, fs.ErrNotExist) {
		t.Skip("this checkout has no frontend")
	}
	registry, err := mapping.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{}
	for _, entry := range registry.List("", "") {
		if path := typeIcon(entry.Icon); path != "" {
			want[path] = true
		}
	}
	for _, path := range slices.Sorted(maps.Keys(want)) {
		provider, _, _ := strings.Cut(path, "/")
		if _, err := os.Stat(filepath.Join(iconDir, provider)); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		source, err := icons.GetIconBytes(path)
		if err != nil {
			t.Errorf("reading the mapped icon %s: %v", path, err)
			continue
		}
		file := filepath.Join(iconDir, filepath.FromSlash(path))
		if *update {
			if err := errors.Join(os.MkdirAll(filepath.Dir(file), 0o750), os.WriteFile(file, source, 0o600)); err != nil {
				t.Fatal(err)
			}
		}
		got, err := os.ReadFile(file) //nolint:gosec // a committed icon
		if err != nil || !bytes.Equal(got, source) {
			t.Errorf("%s is not the mapped icon (%v); run this test with -update", file, err)
		}
	}
	err = filepath.WalkDir(iconDir, func(file string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || strings.HasSuffix(file, ".md") {
			return err
		}
		path, err := filepath.Rel(iconDir, file)
		if err == nil && !want[filepath.ToSlash(path)] {
			t.Errorf("no resource mapping uses %s", file)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
