// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package workspacediagram

import "strings"

// The rules in this file follow the containment rules of stackgraph (pkg/graph/grouping.go) with two
// differences. A resource over several subnets belongs in the network they share, not in the first of
// them. A security group is a resource beside the machines it protects, not a box around them.

// providerRules says how the resources of one provider name each other.
type providerRules struct {
	// name keeps the identifiers of one provider apart from those of another.
	name string
	// networks and subnets are drawn as boxes. A subnet lies in one network.
	networks, subnets map[string]bool
	// groups are boxes that are not part of the network: a resource group or a namespace.
	groups map[string]bool
	// references maps an attribute, or "block.attribute" where the attribute alone says too little, to
	// the types it can name. Nothing else in a state is read as a reference.
	references map[string][]string
	// places are the nested blocks that say where a resource runs. In any other block a network or a
	// subnet is something the resource names: whom a firewall admits, or where a target of it runs.
	places map[string]bool
	// identifiers are the attributes another resource can name this one by, besides its id.
	identifiers []string
	// parts maps a type that only adds to or connects another resource to the attribute naming it.
	parts map[string]string
	// parents finds the resource a type names only by name, in the resource's own id.
	parents map[string]parentInID
	// normalize brings two spellings of one identifier together.
	normalize func(string) string
}

// parentInID says that a resource's id is the id of a resource of parentType, then segment.
type parentInID struct{ field, segment, parentType string }

func set(values ...string) map[string]bool {
	out := make(map[string]bool, len(values))
	for _, value := range values {
		out[value] = true
	}
	return out
}

var (
	awsSecurityGroup = []string{"aws_security_group", "aws_default_security_group"}
	awsRouteTable    = []string{"aws_route_table", "aws_default_route_table"}
	awsLoadBalancer  = []string{"aws_lb", "aws_alb"}
	awsListener      = []string{"aws_lb_listener", "aws_alb_listener"}
	awsTargetGroup   = []string{"aws_lb_target_group", "aws_alb_target_group"}
	awsNetwork       = []string{"aws_vpc", "aws_default_vpc"}
	awsSubnet        = []string{"aws_subnet", "aws_default_subnet"}
	awsKey           = []string{"aws_kms_key", "aws_kms_replica_key"}

	azureMachine = []string{
		"azurerm_linux_virtual_machine", "azurerm_windows_virtual_machine", "azurerm_virtual_machine",
		"azurerm_linux_virtual_machine_scale_set", "azurerm_windows_virtual_machine_scale_set",
	}

	kubernetesNamespace = []string{"kubernetes_namespace", "kubernetes_namespace_v1"}
)

var awsRules = providerRules{
	name:        "aws",
	networks:    set(awsNetwork...),
	subnets:     set(awsSubnet...),
	identifiers: []string{"arn"},
	places: set(
		"broker_node_group_info", "compute_resources", "connect_settings", "ec2_attributes", "endpoint_details",
		"ip_address", "network_configuration", "network_interface", "network_mode_config", "subnet_mapping",
		"vpc_config", "vpc_configuration", "vpc_options", "vpc_settings",
	),
	references: map[string][]string{
		"vpc_id":                       awsNetwork,
		"peer_vpc_id":                  awsNetwork,
		"subnet_id":                    awsSubnet,
		"subnet_ids":                   awsSubnet,
		"subnets":                      awsSubnet,
		"vpc_zone_identifier":          awsSubnet,
		"db_subnet_group_name":         {"aws_db_subnet_group"},
		"subnet_group_name":            {"aws_elasticache_subnet_group", "aws_memorydb_subnet_group", "aws_dax_subnet_group"},
		"cluster_subnet_group_name":    {"aws_redshift_subnet_group"},
		"vpc_security_group_ids":       awsSecurityGroup,
		"security_groups":              awsSecurityGroup,
		"security_group_ids":           awsSecurityGroup,
		"security_group_id":            awsSecurityGroup,
		"source_security_group_id":     awsSecurityGroup,
		"referenced_security_group_id": awsSecurityGroup,
		"gateway_id":                   {"aws_internet_gateway", "aws_vpn_gateway"},
		"internet_gateway_id":          {"aws_internet_gateway"},
		"egress_only_gateway_id":       {"aws_egress_only_internet_gateway"},
		"nat_gateway_id":               {"aws_nat_gateway"},
		"transit_gateway_id":           {"aws_ec2_transit_gateway"},
		"vpc_endpoint_id":              {"aws_vpc_endpoint"},
		"vpc_peering_connection_id":    {"aws_vpc_peering_connection"},
		"network_acl_id":               {"aws_network_acl", "aws_default_network_acl"},
		"network_interface_id":         {"aws_network_interface"},
		"allocation_id":                {"aws_eip"},
		"route_table_id":               awsRouteTable,
		"route_table_ids":              awsRouteTable,
		"load_balancer_arn":            awsLoadBalancer,
		"listener_arn":                 awsListener,
		"target_group_arn":             awsTargetGroup,
		"target_group_arns":            awsTargetGroup,
		"target_group.arn":             awsTargetGroup,
		"target_id":                    append([]string{"aws_instance", "aws_lambda_function"}, awsLoadBalancer...),
		"instance_id":                  {"aws_instance"},
		"instance":                     {"aws_instance"},
		"volume_id":                    {"aws_ebs_volume"},
		"launch_template.id":           {"aws_launch_template"},
		"launch_configuration":         {"aws_launch_configuration"},
		"autoscaling_group_name":       {"aws_autoscaling_group"},
		"iam_instance_profile":         {"aws_iam_instance_profile"},
		"iam_instance_profile.name":    {"aws_iam_instance_profile"},
		"iam_instance_profile.arn":     {"aws_iam_instance_profile"},
		"role":                         {"aws_iam_role"},
		"role_arn":                     {"aws_iam_role"},
		"node_role_arn":                {"aws_iam_role"},
		"task_role_arn":                {"aws_iam_role"},
		"execution_role_arn":           {"aws_iam_role"},
		"policy_arn":                   {"aws_iam_policy"},
		"bucket":                       {"aws_s3_bucket"},
		"s3_bucket":                    {"aws_s3_bucket"},
		"s3_bucket_name":               {"aws_s3_bucket"},
		"kms_key_id":                   awsKey,
		"kms_key_arn":                  awsKey,
		"kms_master_key_id":            awsKey,
		"target_key_id":                awsKey,
		"cluster":                      {"aws_ecs_cluster"},
		"cluster_name":                 {"aws_eks_cluster"},
		"cluster_identifier":           {"aws_rds_cluster"},
		"task_definition":              {"aws_ecs_task_definition"},
		"topic_arn":                    {"aws_sns_topic"},
		"queue_url":                    {"aws_sqs_queue"},
		"event_source_arn":             {"aws_sqs_queue", "aws_kinesis_stream"},
		"endpoint":                     {"aws_sqs_queue", "aws_lambda_function"},
		"function_name":                {"aws_lambda_function"},
		"zone_id":                      {"aws_route53_zone"},
		"certificate_arn":              {"aws_acm_certificate"},
		"secret_id":                    {"aws_secretsmanager_secret"},
		"image_id":                     {"aws_ami"},
		"ami":                          {"aws_ami"},
	},
	parts: map[string]string{
		"aws_route":                                          "route_table_id",
		"aws_route_table_association":                        "route_table_id",
		"aws_main_route_table_association":                   "route_table_id",
		"aws_network_acl_rule":                               "network_acl_id",
		"aws_network_acl_association":                        "network_acl_id",
		"aws_security_group_rule":                            "security_group_id",
		"aws_vpc_security_group_ingress_rule":                "security_group_id",
		"aws_vpc_security_group_egress_rule":                 "security_group_id",
		"aws_vpc_endpoint_route_table_association":           "vpc_endpoint_id",
		"aws_vpc_endpoint_subnet_association":                "vpc_endpoint_id",
		"aws_eip_association":                                "allocation_id",
		"aws_lb_listener":                                    "load_balancer_arn",
		"aws_alb_listener":                                   "load_balancer_arn",
		"aws_lb_listener_rule":                               "listener_arn",
		"aws_alb_listener_rule":                              "listener_arn",
		"aws_lb_listener_certificate":                        "listener_arn",
		"aws_lb_target_group_attachment":                     "target_group_arn",
		"aws_alb_target_group_attachment":                    "target_group_arn",
		"aws_autoscaling_attachment":                         "autoscaling_group_name",
		"aws_autoscaling_policy":                             "autoscaling_group_name",
		"aws_autoscaling_schedule":                           "autoscaling_group_name",
		"aws_volume_attachment":                              "instance_id",
		"aws_iam_role_policy":                                "role",
		"aws_iam_role_policy_attachment":                     "role",
		"aws_iam_instance_profile":                           "role",
		"aws_s3_bucket_acl":                                  "bucket",
		"aws_s3_bucket_cors_configuration":                   "bucket",
		"aws_s3_bucket_lifecycle_configuration":              "bucket",
		"aws_s3_bucket_logging":                              "bucket",
		"aws_s3_bucket_notification":                         "bucket",
		"aws_s3_bucket_ownership_controls":                   "bucket",
		"aws_s3_bucket_policy":                               "bucket",
		"aws_s3_bucket_public_access_block":                  "bucket",
		"aws_s3_bucket_versioning":                           "bucket",
		"aws_s3_bucket_website_configuration":                "bucket",
		"aws_kms_alias":                                      "target_key_id",
		"aws_secretsmanager_secret_version":                  "secret_id",
		"aws_sns_topic_subscription":                         "topic_arn",
		"aws_sqs_queue_policy":                               "queue_url",
		"aws_lambda_event_source_mapping":                    "function_name",
		"aws_lambda_permission":                              "function_name",
		"aws_route53_record":                                 "zone_id",
		"aws_s3_bucket_server_side_encryption_configuration": "bucket",
	},
}

var azureRules = providerRules{
	name:      "azure",
	networks:  set("azurerm_virtual_network"),
	subnets:   set("azurerm_subnet"),
	groups:    set("azurerm_resource_group"),
	normalize: strings.ToLower,
	places: set(
		"default_node_pool", "frontend_ip_configuration", "gateway_ip_configuration", "ip_configuration",
		"ip_configurations", "nat_ip_configuration", "network_configuration", "network_profile",
		"virtual_network_configuration",
	),
	parents: map[string]parentInID{
		"azurerm_subnet":                {"virtual_network_name", "/subnets/", "azurerm_virtual_network"},
		"azurerm_network_security_rule": {"network_security_group_name", "/securityrules/", "azurerm_network_security_group"},
	},
	references: map[string][]string{
		"subnet_id":                  {"azurerm_subnet"},
		"vnet_subnet_id":             {"azurerm_subnet"},
		"delegated_subnet_id":        {"azurerm_subnet"},
		"virtual_network_subnet_ids": {"azurerm_subnet"},
		"virtual_network_id":         {"azurerm_virtual_network"},
		"remote_virtual_network_id":  {"azurerm_virtual_network"},
		"network_interface_id":       {"azurerm_network_interface"},
		"network_interface_ids":      {"azurerm_network_interface"},
		"network_security_group_id":  {"azurerm_network_security_group"},
		"public_ip_address_id":       {"azurerm_public_ip"},
		"public_ip_address_ids":      {"azurerm_public_ip"},
		"route_table_id":             {"azurerm_route_table"},
		"nat_gateway_id":             {"azurerm_nat_gateway"},
		"loadbalancer_id":            {"azurerm_lb"},
		"backend_address_pool_id":    {"azurerm_lb_backend_address_pool"},
		"backend_address_pool_ids":   {"azurerm_lb_backend_address_pool"},
		"virtual_machine_id":         azureMachine,
		"managed_disk_id":            {"azurerm_managed_disk"},
		"storage_account_id":         {"azurerm_storage_account"},
		"key_vault_id":               {"azurerm_key_vault"},
		"identity_ids":               {"azurerm_user_assigned_identity"},
		"log_analytics_workspace_id": {"azurerm_log_analytics_workspace"},
		"service_plan_id":            {"azurerm_service_plan"},
		"server_id":                  {"azurerm_mssql_server", "azurerm_postgresql_flexible_server", "azurerm_mysql_flexible_server"},
		"kubernetes_cluster_id":      {"azurerm_kubernetes_cluster"},
	},
	parts: map[string]string{
		"azurerm_network_security_rule":                              "network_security_group_name",
		"azurerm_subnet_network_security_group_association":          "network_security_group_id",
		"azurerm_network_interface_security_group_association":       "network_security_group_id",
		"azurerm_subnet_route_table_association":                     "route_table_id",
		"azurerm_subnet_nat_gateway_association":                     "nat_gateway_id",
		"azurerm_nat_gateway_public_ip_association":                  "nat_gateway_id",
		"azurerm_lb_backend_address_pool":                            "loadbalancer_id",
		"azurerm_lb_probe":                                           "loadbalancer_id",
		"azurerm_lb_rule":                                            "loadbalancer_id",
		"azurerm_network_interface_backend_address_pool_association": "backend_address_pool_id",
		"azurerm_virtual_machine_data_disk_attachment":               "virtual_machine_id",
		"azurerm_storage_container":                                  "storage_account_id",
		"azurerm_storage_share":                                      "storage_account_id",
		"azurerm_key_vault_access_policy":                            "key_vault_id",
		"azurerm_key_vault_secret":                                   "key_vault_id",
		"azurerm_key_vault_key":                                      "key_vault_id",
	},
}

var googleRules = providerRules{
	name:        "google",
	networks:    set("google_compute_network"),
	subnets:     set("google_compute_subnetwork"),
	identifiers: []string{"self_link", "email", "name"},
	places:      set("gce_cluster_config", "network_interface", "node_config"),
	normalize: func(value string) string {
		if at := strings.Index(value, "projects/"); at > 0 && strings.HasPrefix(value, "https://") {
			return value[at:]
		}
		return strings.TrimPrefix(strings.TrimPrefix(value, "serviceAccount:"), "b/")
	},
	references: map[string][]string{
		"network":               {"google_compute_network"},
		"private_network":       {"google_compute_network"},
		"subnetwork":            {"google_compute_subnetwork"},
		"service_account.email": {"google_service_account"},
		"service_account":       {"google_service_account"},
		"service_account_email": {"google_service_account"},
		"instance":              {"google_sql_database_instance"},
		"router":                {"google_compute_router"},
		"bucket":                {"google_storage_bucket"},
		"member":                {"google_service_account"},
	},
	parts: map[string]string{
		"google_compute_router_nat":        "router",
		"google_storage_bucket_iam_member": "bucket",
		"google_sql_database":              "instance",
		"google_sql_user":                  "instance",
	},
}

var oracleRules = providerRules{
	name:     "oracle",
	networks: set("oci_core_vcn", "oci_core_virtual_network"),
	subnets:  set("oci_core_subnet"),
	places:   set("create_vnic_details", "network_details", "placement_configs", "vnics"),
	references: map[string][]string{
		"vcn_id":            {"oci_core_vcn", "oci_core_virtual_network"},
		"subnet_id":         {"oci_core_subnet"},
		"subnet_ids":        {"oci_core_subnet"},
		"route_table_id":    {"oci_core_route_table"},
		"network_entity_id": {"oci_core_internet_gateway", "oci_core_nat_gateway", "oci_core_service_gateway", "oci_core_drg"},
		"security_list_ids": {"oci_core_security_list"},
		"nsg_ids":           {"oci_core_network_security_group"},
		"instance_id":       {"oci_core_instance"},
		"volume_id":         {"oci_core_volume"},
	},
	parts: map[string]string{"oci_core_volume_attachment": "instance_id"},
}

var kubernetesRules = providerRules{
	name:       "kubernetes",
	groups:     set(kubernetesNamespace...),
	references: map[string][]string{"metadata.namespace": kubernetesNamespace},
}

// rulesByProvider is keyed by provider source, so a type name of another publisher's provider never
// takes the rules of the provider it resembles.
var rulesByProvider = map[string]*providerRules{
	"hashicorp/aws":         &awsRules,
	"hashicorp/azurerm":     &azureRules,
	"hashicorp/google":      &googleRules,
	"hashicorp/google-beta": &googleRules,
	"oracle/oci":            &oracleRules,
	"hashicorp/kubernetes":  &kubernetesRules,
}

// outsideNetwork names types whose reference to a network or subnet does not place them in it.
var outsideNetwork = set(
	"aws_cloudwatch_event_target", "aws_ec2_fleet", "aws_launch_configuration", "aws_launch_template",
	"aws_route53_zone", "aws_route53_zone_association", "aws_scheduler_schedule", "aws_spot_fleet_request",
	"aws_vpc_peering_connection", "aws_vpc_peering_connection_accepter",
	"azurerm_key_vault", "azurerm_storage_account", "azurerm_virtual_network_peering",
	"google_compute_instance_template", "google_compute_network_peering",
	"google_compute_region_instance_template", "google_dataproc_workflow_template",
	"google_sql_database_instance", "oci_core_instance_configuration",
)

// wholeNetwork names types that act on subnets but belong to the network.
var wholeNetwork = set("aws_network_acl", "aws_default_network_acl", "aws_route_table", "aws_default_route_table")

// networkByMembership lists the attributes whose security groups place a resource in their network
// when nothing else does: a security group can only protect a resource of its own network.
var networkByMembership = set("vpc_security_group_ids", "security_group_ids", "security_groups")

// box also answers for a provider without rules.
func (r *providerRules) box(resourceType string) bool {
	return r != nil && (r.networks[resourceType] || r.subnets[resourceType] || r.groups[resourceType])
}

func (r *providerRules) normalized(value string) string {
	if r.normalize != nil {
		return r.normalize(value)
	}
	return value
}
