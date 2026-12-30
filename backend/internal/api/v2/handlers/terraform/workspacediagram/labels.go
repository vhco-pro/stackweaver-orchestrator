// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package workspacediagram

import "strings"

// typeLabels holds the types whose name does not say what the resource is called.
var typeLabels = map[string]string{
	"aws_instance":                        "EC2 instance",
	"aws_lb":                              "Load balancer",
	"aws_alb":                             "Load balancer",
	"aws_elb":                             "Classic load balancer",
	"aws_lb_listener":                     "Listener",
	"aws_lb_listener_rule":                "Listener rule",
	"aws_lb_target_group":                 "Target group",
	"aws_lb_target_group_attachment":      "Target group attachment",
	"aws_eip":                             "Elastic IP",
	"aws_db_instance":                     "RDS database",
	"aws_vpc_security_group_ingress_rule": "Security group ingress rule",
	"aws_vpc_security_group_egress_rule":  "Security group egress rule",
	"google_compute_network":              "VPC network",
	"google_compute_subnetwork":           "Subnet",
	"google_compute_instance":             "VM instance",
}

// labelWords holds the words that are not written in lower case.
var labelWords = map[string]string{
	"acl": "ACL", "acm": "ACM", "ami": "AMI", "api": "API", "autoscaling": "Auto Scaling", "cdn": "CDN",
	"cloudfront": "CloudFront", "cloudwatch": "CloudWatch", "db": "DB", "dns": "DNS", "dynamodb": "DynamoDB",
	"ebs": "EBS", "ec2": "EC2", "ecr": "ECR", "ecs": "ECS", "efs": "EFS", "eks": "EKS", "elasticache": "ElastiCache",
	"iam": "IAM", "id": "ID", "ip": "IP", "kms": "KMS", "lambda": "Lambda", "lb": "load balancer", "mssql": "SQL Server",
	"mysql": "MySQL", "nat": "NAT", "postgresql": "PostgreSQL", "rds": "RDS", "route53": "Route 53", "s3": "S3",
	"secretsmanager": "Secrets Manager", "sns": "SNS", "sql": "SQL", "sqs": "SQS", "ssh": "SSH", "ssm": "SSM",
	"tls": "TLS", "vcn": "VCN", "vpc": "VPC", "vpn": "VPN", "waf": "WAF", "wafv2": "WAF",
}

// typeLabel writes a resource type in words: aws_internet_gateway is an Internet gateway.
func typeLabel(resourceType string) string {
	if label := typeLabels[resourceType]; label != "" {
		return label
	}
	name := resourceType
	for _, prefix := range []string{"aws_", "azurerm_", "google_compute_", "google_", "kubernetes_", "oci_core_", "oci_"} {
		if rest, found := strings.CutPrefix(name, prefix); found {
			name = rest
			break
		}
	}
	if strings.HasPrefix(resourceType, "kubernetes_") {
		name = strings.TrimSuffix(name, "_v1")
	}
	var words []string
	for word := range strings.SplitSeq(name, "_") {
		if known, found := labelWords[word]; found {
			word = known
		}
		if word != "" {
			words = append(words, word)
		}
	}
	label := strings.Join(words, " ")
	if label == "" {
		return resourceType
	}
	return strings.ToUpper(label[:1]) + label[1:]
}

// The mappings draw every subnet with the icon of a public one and a security group as AWS Shield.
// Both would say something the state does not.
var wrongIcons = set("aws/Groups/Public-subnet_32.png", "aws/Arch_Security-Identity/Arch_AWS-Shield_64.png")

func typeIcon(path string) string {
	if wrongIcons[path] {
		return ""
	}
	return path
}
