output "instances" {
  description = "Instance IDs, for Systems Manager commands."
  value = merge(
    { for k, i in aws_instance.gateway : k => i.id },
    { client = aws_instance.client.id, outside = aws_instance.outside.id },
  )
}

output "gateway_interfaces" {
  description = "Each gateway's interface ID."
  value       = { for k, n in aws_network_interface.gateway : k => n.id }
}

output "gateway_addresses" {
  description = "Each gateway's primary private address."
  value       = local.gateways
}

output "gateway_public_ips" {
  description = "Each gateway's own public address."
  value       = { for k, e in aws_eip.gateway : k => e.public_ip }
}

output "floating" {
  description = "The floating target address and its public address."
  value = {
    private       = local.floating
    public        = aws_eip.floating.public_ip
    allocation_id = aws_eip.floating.allocation_id
  }
}

output "outside_ip" {
  description = "The outside host's public address."
  value       = aws_instance.outside.public_ip
}

output "target_group_arn" {
  description = "The GENEVE target group."
  value       = aws_lb_target_group.this.arn
}

output "client_route_table_id" {
  description = "The client subnet's route table."
  value       = aws_route_table.client.id
}

output "gwlb_endpoint_id" {
  description = "The GWLB endpoint the client's default route points at."
  value       = aws_vpc_endpoint.gwlb.id
}
