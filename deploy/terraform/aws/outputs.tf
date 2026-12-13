output "controller_role_arn" {
  description = "IAM role for the controller. With identity \"irsa\", set it as the chart's controller.serviceAccount.annotations.\"eks.amazonaws.com/role-arn\"."
  value       = aws_iam_role.controller.arn
}

output "slots" {
  description = "Every slot: ENI ID, zone, public IP, IPv6 address (null unless slot_ipv6), Gateway Load Balancer target address (null in Direct mode), and egress address (null without state_sync)."
  value = {
    for k, eni in local.slot_enis : k => {
      network_interface_id = eni.id
      availability_zone    = data.aws_subnet.slot[split("/", k)[0]].availability_zone
      public_ip            = local.slot_eips[k].public_ip
      ipv6_address         = local.slot_ipv6 ? one(eni.ipv6_addresses) : null
      # The slot's own Gateway Load Balancer target address; null in Direct mode.
      target_ip = local.gwlb ? terraform_data.slot_target_ip[k].output : null
      # The slot's own egress address; null without state_sync.
      egress_ip = contains(keys(local.sync_slots), k) ? terraform_data.slot_egress_ip[k].output : null
    }
  }
}

output "route_mode" {
  description = "The route mode the module built for: the pools' spec.routeMode is \"GatewayLoadBalancer\" or \"Direct\" to match."
  value       = local.gwlb ? "GatewayLoadBalancer" : "Direct"
}

output "target_group_arn" {
  description = "The GENEVE target group the controller registers gateways in, for the pools' spec.gatewayLoadBalancer.targetGroupARN; null in Direct mode."
  value       = local.gwlb ? aws_lb_target_group.gwlb[0].arn : null
}

output "gateway_load_balancer_endpoint_ids" {
  description = "The Gateway Load Balancer endpoint of each zone, keyed as slot_subnets, for routes you add yourself; empty in Direct mode."
  value       = { for z, e in aws_vpc_endpoint.gwlb : z => e.id }
}

output "egress_pool_route" {
  description = "The route settings of an EgressPool for this install, as YAML to merge into its spec."
  value = local.gwlb ? join("\n", [
    "routeMode: GatewayLoadBalancer",
    "gatewayLoadBalancer:",
    "  targetGroupARN: ${aws_lb_target_group.gwlb[0].arn}",
    "  healthCheckPort: ${var.health_check_port}",
    var.state_sync ? "stateSync: Enabled\n" : "",
  ]) : "routeMode: Direct\n${var.state_sync ? "stateSync: Enabled\n" : ""}"
}

output "nat64_prefix" {
  description = "The NAT64 prefix routed to the slots, for the pools' spec.nat64.prefix; null without nat64_route_table_ids."
  value       = local.nat64 ? var.nat64_prefix : null
}

output "public_ips" {
  description = "The addresses the cluster's selected traffic leaves from. Give these to anyone who allow-lists your egress."
  value       = sort([for e in local.slot_eips : e.public_ip])
}

output "slot_security_group_id" {
  description = "Security group on every slot. In Direct mode it admits only the bootstrap and NAT64 sources, if any; in gatewayLoadBalancer mode, only GENEVE and the health check from the load balancer's subnets; a rule from outside the VPC makes the controller quarantine the slots."
  value       = aws_security_group.slot.id
}
