output "cluster_name" {
  description = "EKS cluster name, also the chart's clusterName."
  value       = aws_eks_cluster.this.name
}

output "region" {
  description = "Region of every resource."
  value       = var.region
}

output "kubernetes_version" {
  description = "EKS version the cluster runs."
  value       = aws_eks_cluster.this.version
}

output "registry" {
  description = "ECR registry and repository prefix for this run's images and chart."
  value       = "${local.registry}/${local.name}"
}

output "slots" {
  description = "Every slot: ENI ID, zone and public IP."
  value       = module.natterjack.slots
}

output "public_ips" {
  description = "The slots' public IPs."
  value       = module.natterjack.public_ips
}

output "slot_security_group_id" {
  description = "Security group on every slot."
  value       = module.natterjack.slot_security_group_id
}

output "controller_role_arn" {
  description = "The controller's IAM role."
  value       = module.natterjack.controller_role_arn
}

output "zones" {
  description = "The two zones in use."
  value       = local.zones
}

output "outside" {
  description = "The internet-side server."
  value = {
    instance_id = aws_instance.outside.id
    # Its interface: its flow-log stream is named after it.
    network_interface_id = aws_instance.outside.primary_network_interface_id
    public_ip            = aws_instance.outside.public_ip
    # IPv6 variant only: its own IPv6 address, from which it probes the
    # slots', and a name with only an A record for it, in the cluster VPC.
    ipv6_address = local.ipv6 ? one(aws_instance.outside.ipv6_addresses) : null
    name         = local.ipv6 ? trimsuffix(aws_route53_record.outside[0].fqdn, ".") : null
  }
}

output "attacker" {
  description = "The instance that probes the slots from their subnet."
  value = {
    instance_id  = aws_instance.attacker.id
    public_ip    = aws_instance.attacker.public_ip
    private_ip   = aws_instance.attacker.private_ip
    ipv6_address = local.ipv6 ? one(aws_instance.attacker.ipv6_addresses) : null
  }
}

output "ip_family" {
  description = "The cluster's IP family."
  value       = var.ip_family
}

output "nat64_prefix" {
  description = "The NAT64 prefix routed to the slots; null in the IPv4 variant."
  value       = module.natterjack.nat64_prefix
}

output "vpc_ipv6_cidr" {
  description = "The cluster VPC's IPv6 block; null in the IPv4 variant."
  value       = local.ipv6_cidr
}

output "node_groups" {
  description = "Managed node group names."
  value       = [for g in aws_eks_node_group.this : g.node_group_name]
}

output "receivers" {
  description = "The bench's receivers: instance ID and public IPv4 address."
  value       = [for r in aws_instance.receiver : { id = r.id, public_ip = r.public_ip }]
}

output "bench_gateways" {
  description = "The bench's gateway node count, which hack/eks-bench.sh waits for."
  value       = var.bench_gateways
}

output "route_mode" {
  description = "The module's route mode."
  value       = module.natterjack.route_mode
}

output "target_group_arn" {
  description = "The Gateway Load Balancer's target group, in gatewayLoadBalancer mode."
  value       = module.natterjack.target_group_arn
}

output "state_sync" {
  description = "Whether the slots were built for connection state sync."
  value       = var.state_sync
}

output "egress_pool_route" {
  description = "The module's route settings for an EgressPool, as YAML to merge into its spec: the route mode, the load balancer's target group, and stateSync."
  value       = module.natterjack.egress_pool_route
}

output "flow_log_group" {
  description = "CloudWatch log group of the slots' and outside's flow logs: one stream per interface."
  value       = aws_cloudwatch_log_group.flows.name
}
