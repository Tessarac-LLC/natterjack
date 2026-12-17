---
title: Natterjack
description: Highly available, zone-aware egress gateways for Kubernetes that replace cloud NAT gateways.
# The home page is drawn by layouts/home.html from the parameters below.
# Every figure here comes from the documentation page it links to; change
# them together.
hero:
  eyebrow: Open source · Apache-2.0 · Amazon EKS
  title: Egress for Kubernetes, without the NAT gateway bill.
  lead: >-
    Natterjack runs highly available, zone-aware egress gateways as pods on
    the nodes you already have. Replace managed NAT gateways and their
    per-gigabyte charge, without opening your private subnets.
  primary: {label: Get started, page: /docs/install}
  secondary: {label: How it works, page: /docs/overview}
  terminal:
    title: Install on EKS
    lines:
      - {comment: "Slots come from your Terraform; then:"}
      - {command: "helm install natterjack \\"}
      - {cont: "oci://ghcr.io/tessarac-llc/charts/natterjack \\"}
      - {cont: "--version 1.2.11 \\"}
      - {cont: "--namespace natterjack \\"}
      - {cont: "--create-namespace \\"}
      - {cont: "--set clusterName=prod-east \\"}
      - {cont: "--set controller.aws.region=us-east-1"}
      - {comment: "Create an EgressPool, then wait for Ready:"}
      - {command: "kubectl get egresspool default"}
      - {comment: "natterjack doctor must report GO:"}
      - {command: "helm test natterjack \\"}
      - {cont: "--namespace natterjack --logs"}
stats:
  - {value: "$0", label: per-gigabyte processing charge}
  - {value: "< 1 s", label: failover when a gateway dies}
  - {value: "100 ms", label: default health-probe interval}
  - {value: "$21.90", label: "a month for three zones' slot addresses, two per zone"}
features:
  title: Built for production egress
  lead: Everything a managed NAT gateway does for your pods, on infrastructure you already own and operate.
  items:
    - icon: fa-solid fa-coins
      title: No per-gigabyte processing charge
      text: Traffic leaves through Elastic IPs on interfaces your infrastructure-as-code already owns. No new load balancers or managed gateways; the gateways run on nodes you already pay for.
    - icon: fa-solid fa-layer-group
      title: Active-active, zone-aware
      text: Every gateway in a zone carries traffic at once. Flows prefer gateways in their own zone, so they never pay for cross-zone transfer unless a zone has none left.
    - icon: fa-solid fa-bolt
      title: Sub-second failover
      text: Health is probed every 100 ms by default, over the tunnel. When a gateway dies, only its flows move; established connections on healthy gateways are untouched.
    - icon: fa-solid fa-shield-halved
      title: Secure without extra configuration
      text: Each egress interface lives in its own network namespace, which drops new connections from the internet and is invisible to the node's processes, CNI and firewall.
    - icon: fa-solid fa-code-branch
      title: Your IaC stays in charge
      text: Interfaces, addresses and routes are declared in Terraform or CloudFormation. Natterjack discovers them by tag and never creates, retags or deletes them, so there is no drift to fight.
    - icon: fa-solid fa-network-wired
      title: Works with your CNI and mesh
      text: Built on the Linux kernel's own NAT and tunnelling. Under Cilium's and Calico's eBPF data planes, small eBPF programs hand traffic to the same steering rules. Sits beneath Istio and Linkerd meshes.
how:
  title: How it works
  lead: Pods' internet traffic is tunnelled to a healthy gateway in the same zone and translated to that gateway's public address.
  steps:
    - title: Declare egress slots
      text: Your Terraform or CloudFormation creates network interfaces with Elastic IPs in each public subnet and tags them for the cluster.
      page: /docs/install
    - title: Install the chart
      text: An EgressPool claims the slots. The controller attaches each one to a node in its zone, which then runs a gateway for it.
      page: /docs/concepts
    - title: Check, then move traffic
      text: "`natterjack doctor` must report GO. Policies then move traffic off the NAT gateway one namespace at a time, reversibly."
      page: /docs/migrate
compare:
  title: Natterjack and a managed NAT gateway
  lead: Prices are AWS on-demand list prices for US East, read from the AWS Price List API on 15 November 2026.
  columns: [Managed NAT gateway, Natterjack]
  rows:
    - {label: Hourly charge per zone, a: "$0.045 for the gateway, plus $0.005 for its public IPv4 address", b: "$0.005 for each slot's public IPv4 address (two slots per zone by default)"}
    - {label: Per GB that leaves through it, a: "$0.045 processing", b: "None"}
    - {label: Data transfer out to the internet, a: "AWS's usual rates", b: "The same rates"}
    - {label: Where it runs, a: "An AWS-managed service, usually one per zone", b: "Pods on nodes you already pay for"}
    - {label: Operating it, a: "Nothing to run", b: "Software you run and upgrade"}
  note: Gateway nodes also spend CPU, network allowance and interface slots on forwarding.
  link: {label: Read the full cost comparison, page: /docs/cost}
cost:
  title: What three zones cost in a month
  lead: Data transfer out costs the same either way, so it is left out.
  rows:
    - {traffic: "1 TB", nat: "$154.50", nj: "$21.90"}
    - {traffic: "10 TB", nat: "$559.50", nj: "$21.90"}
    - {traffic: "100 TB", nat: "$4,609.50", nj: "$21.90"}
  caveat: A new cluster that needs VPC interface endpoints only for Natterjack pays $131.40 a month for them across three zones, so below about 1 TB a month a NAT gateway is still cheaper.
  link: {label: See when a NAT gateway is still cheaper, page: /docs/cost}
security:
  title: Built to need as little as possible
  lead: Natterjack sits in the path of a cluster's internet traffic, so each part holds only what it needs, and each claim names where it is enforced.
  items:
    - {title: Inbound is dropped, text: "Each slot lives in its own network namespace, where nftables drops new connections from the internet. The node's processes, CNI and firewall never see it."}
    - {title: A narrow cloud role, text: "The controller's IAM role may attach and detach only this cluster's slots, and only on this cluster's instances. The agent holds no cloud credentials."}
    - {title: Hardened by default, text: "The controller runs as non-root with every capability dropped, a read-only root filesystem and the RuntimeDefault seccomp profile."}
    - {title: A verifiable supply chain, text: "Images are signed with Sigstore and published with an SPDX SBOM and SLSA build provenance. The chart is signed and pins every image by digest."}
  links:
    - {label: Security model, page: /docs/security}
    - {label: Verify a release, page: /docs/security/verify}
cta:
  title: Move your first namespace off the NAT gateway today.
  lead: The NAT gateway keeps carrying traffic until a policy selects it, so every step can be undone until you delete it.
  primary: {label: Read the install guide, page: /docs/install}
---
