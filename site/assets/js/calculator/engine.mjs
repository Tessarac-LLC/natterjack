// Natterjack sizing and compliance calculator: the arithmetic and the rules,
// with no DOM, so node --test can check every branch. calculator.mjs binds it
// to the page.
//
// Every figure comes from data the site builds in:
//   aws.json        hack/calculator-data.py (EC2 API + AWS Price List API)
//   guidance.json   framework guidance, each item citing its source
//   measured.json   Natterjack's own measured failover and throughput
// Nothing here is a guess dressed as a number: when an input is missing, the
// result says what it assumed.

export const HOURS_PER_MONTH = 730;
export const GB_PER_TB = 1000;

// The internet gateway's limit on one instance (AWS EC2 bandwidth docs):
// less than 32 vCPUs, 5 Gbps; more than 32, half the instance's bandwidth.
// The page does not say what happens at exactly 32, so that case takes the
// smaller of the two. Its exceptions (C8in, C8ine, M8in, M8ine, M8idn, R8in,
// R8idn, X9g, X9gd: their baseline) are not in aws.json.
export function internetGbps(inst) {
  const half = inst.baseline_gbps / 2;
  if (inst.vcpus < 32) return Math.min(inst.baseline_gbps, 5);
  if (inst.vcpus > 32) return half;
  return Math.min(inst.baseline_gbps, 5, half);
}

// Average Gbps of a month's gigabytes.
export function averageGbps(gbPerMonth) {
  return (gbPerMonth * 8) / (HOURS_PER_MONTH * 3600);
}

const SEVERITY = { blocker: 0, condition: 1, note: 2 };

// A finite number, else null.
const figure0 = (v) => (typeof v === "number" && Number.isFinite(v) ? v : null);

function frameworkRules(guidance, ids) {
  return ids.map((id) => {
    const f = guidance.frameworks[id];
    if (!f) throw new Error(`unknown framework ${id}`);
    return { id, ...f };
  });
}

// Strictest placement any selected framework asks for.
function placementFor(rules) {
  const order = ["shared", "dedicated-recommended", "dedicated"];
  let p = "shared";
  for (const r of rules) {
    if (order.indexOf(r.placement) > order.indexOf(p)) p = r.placement;
  }
  return p;
}

// Cheapest dedicated node type (in this region) that gives the zone its
// capacity, by monthly cost of the whole zone's gateway nodes.
export function cheapestDedicated(instances, region, peakGbpsPerZone, spare, families) {
  let best = null;
  for (const inst of instances) {
    const family = inst.type.split(".")[0];
    if (families && !families.includes(family)) continue;
    const price = inst.price_per_hour[region];
    if (price === undefined) continue;
    const per = internetGbps(inst);
    if (per <= 0) continue;
    const count = Math.max(1, Math.ceil(peakGbpsPerZone / per)) + spare;
    const monthly = count * price * HOURS_PER_MONTH;
    if (!best || monthly < best.monthlyPerZone - 1e-9 ||
        (Math.abs(monthly - best.monthlyPerZone) < 1e-9 && count < best.countPerZone)) {
      best = { instance: inst, perNodeGbps: per, countPerZone: count, monthlyPerZone: monthly };
    }
  }
  return best;
}

/**
 * calculate(input, data) -> result
 *
 * input:
 *   kubernetes      "eks" | "self-managed-aws" | "other-cloud" | "none"
 *   environment     "production" | "development" | "both"
 *   frameworks      [framework ids from guidance.json]
 *   region          key of data.aws.regions
 *   zones           availability zones in use (>= 1)
 *   natGateways     NAT gateways today (one per zone is AWS's advice)
 *   gbPerMonth      GB the NAT gateways process a month (CloudWatch BytesInFromSource + BytesInFromDestination), or null
 *   peakGbps        peak Gbps across all NAT gateways, or null
 *   peakToAverage   ratio used when peakGbps is null (default 3)
 *   routedShare     0..1, share of that traffic NOT from Kubernetes pods (EC2, Lambda, RDS, ...)
 *   placement       "auto" | "shared" | "dedicated"
 *   sharedNodeType  the existing nodes' instance type, for shared placement
 *   routeMode       "auto" | "direct" | "gatewayLoadBalancer"
 *   byoip           true if slots use your own address pool (no public IPv4 charge)
 */
export function calculate(input, data) {
  const { aws, guidance, measured } = data;
  const notes = [];
  const risks = [];

  if (input.kubernetes === "none") {
    return {
      verdict: "not-applicable",
      headline: "Natterjack doesn't apply",
      reason: "Natterjack is a Kubernetes operator: its agent and controller run in a cluster. Without Kubernetes on AWS, keep the NAT gateway.",
      risks: [], notes: [],
    };
  }
  if (input.kubernetes === "other-cloud") {
    return {
      verdict: "not-applicable",
      headline: "Natterjack doesn't apply",
      reason: "Natterjack replaces the AWS NAT gateway: it moves AWS network interfaces and Elastic IPs. It does not run on other clouds.",
      risks: [], notes: [],
    };
  }

  const region = aws.regions[input.region];
  if (!region) throw new Error(`unknown region ${input.region}`);
  const zones = Math.max(1, Math.floor(input.zones || 1));
  const natGateways = Math.max(0, Math.floor(figure0(input.natGateways) ?? zones));
  const routedShare = Math.min(1, Math.max(0, figure0(input.routedShare) ?? 0.5));
  const environment = input.environment || "production";
  const production = environment !== "development";
  const rules = frameworkRules(guidance, input.frameworks || []);

  // Traffic.
  const ratio = input.peakToAverage > 0 ? input.peakToAverage : 3;
  // A missing, non-numeric or negative figure counts as not entered.
  const figure = (v) => (typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : null);
  let gbPerMonth = figure(input.gbPerMonth);
  let peakGbps = figure(input.peakGbps);
  if (gbPerMonth == null && peakGbps == null) {
    return {
      verdict: "need-input",
      headline: "Enter your NAT gateways' traffic",
      reason: "The recommendation needs either the GB your NAT gateways process a month or their peak Gbps (both are in CloudWatch, see below).",
      risks: [], notes: [],
    };
  }
  if (peakGbps == null) {
    peakGbps = averageGbps(gbPerMonth) * ratio;
    notes.push(`Peak estimated as ${ratio}× the month's average (${averageGbps(gbPerMonth).toFixed(2)} Gbps). Enter your CloudWatch peak for a firmer sizing.`);
  }
  if (gbPerMonth == null) {
    gbPerMonth = ((peakGbps / ratio) * HOURS_PER_MONTH * 3600) / 8;
    notes.push(`Monthly GB estimated from the peak at a ${ratio}:1 peak-to-average ratio. Enter your CloudWatch bytes for exact costs.`);
  }
  const peakPerZone = peakGbps / zones;
  const routedPeakPerZone = peakPerZone * routedShare;

  // Placement.
  const required = placementFor(rules);
  let placement = input.placement === "shared" || input.placement === "dedicated" ? input.placement : null;
  if (!placement) placement = required === "shared" ? "shared" : "dedicated";
  if (placement === "shared" && required === "dedicated") {
    risks.push({
      severity: "blocker",
      text: "A selected framework calls for gateways on dedicated nodes (see its guidance below); you chose shared nodes.",
    });
  } else if (placement === "shared" && required === "dedicated-recommended") {
    risks.push({
      severity: "condition",
      text: "A selected framework recommends dedicated gateway nodes. Sharing nodes needs the isolation argument documented and accepted by your assessor.",
    });
  }

  // Gateway nodes per zone.
  const spare = production ? 1 : 0;
  let nodes;
  if (placement === "dedicated") {
    nodes = cheapestDedicated(aws.instances, input.region, peakPerZone, spare, guidance.dedicated_families);
    if (!nodes) throw new Error(`no priced instance type in ${input.region}`);
  } else {
    const inst = aws.instances.find((i) => i.type === input.sharedNodeType);
    if (!inst) {
      return {
        verdict: "need-input",
        headline: "Choose your nodes' instance type",
        reason: "Shared placement runs gateways on your existing nodes; their instance type sets how much each can carry.",
        risks: [], notes: [],
      };
    }
    const per = internetGbps(inst);
    nodes = { instance: inst, perNodeGbps: per, countPerZone: Math.max(1, Math.ceil(peakPerZone / per)) + spare, monthlyPerZone: 0 };
    notes.push(`Shared nodes: no new instances, but each gateway node gives up to ${per} Gbps of its own network allowance to forwarded traffic at peak.`);
  }

  // Route mode for routed (non-Kubernetes) traffic. In direct mode the
  // gateway the zone's route names carries all of the zone's routed traffic
  // plus its share of the steered traffic, which agents spread evenly by
  // connection hash over the zone's gateways (concepts: "How a packet
  // leaves"). The share is counted over the gateways left with the spare
  // down, the same N+1 the node count is sized for.
  const gwlbFlagged = rules.some((r) => r.gwlb_scope_flag);
  const carrying = Math.max(1, nodes.countPerZone - spare);
  const routeGatewayPeak = routedPeakPerZone + (peakPerZone - routedPeakPerZone) / carrying;
  const directOverflows = routedShare > 0 && routeGatewayPeak > nodes.perNodeGbps;
  let routeMode = input.routeMode === "direct" || input.routeMode === "gatewayLoadBalancer" ? input.routeMode : null;
  if (!routeMode) routeMode = directOverflows ? "gatewayLoadBalancer" : "direct";
  if (routeMode === "direct" && directOverflows) {
    risks.push({
      severity: "blocker",
      text: `In direct mode the gateway the zone's route names carries ${routeGatewayPeak.toFixed(1)} Gbps at peak: all ${routedPeakPerZone.toFixed(1)} Gbps of the zone's routed traffic plus its share of the pods' traffic, more than one gateway node carries (${nodes.perNodeGbps} Gbps). Use the Gateway Load Balancer mode, larger nodes, ${routedPeakPerZone < nodes.perNodeGbps ? "more gateway nodes, " : ""}or split subnets across route tables.`,
    });
  }
  if (routeMode === "gatewayLoadBalancer") {
    risks.push({ severity: "condition", text: guidance.routes.gatewayLoadBalancer });
    if (gwlbFlagged) risks.push({ severity: "condition", text: guidance.gwlb_scope_note });
  }
  if (routedShare > 0) risks.push({ severity: "note", text: guidance.routes.routedFailover });

  // Limits shared with the NAT gateway.
  if (routeMode === "gatewayLoadBalancer" && routedPeakPerZone > 100) {
    risks.push({ severity: "blocker", text: `Routed traffic peaks at ${routedPeakPerZone.toFixed(0)} Gbps per zone, more than a Gateway Load Balancer endpoint's 100 Gbps per zone (AWS docs). Split it across more route tables and endpoints.` });
  }
  if (peakPerZone > 100) {
    notes.push(`${peakPerZone.toFixed(0)} Gbps per zone is more than one NAT gateway's 100 Gbps (AWS docs), so you already run several per zone. Steered traffic from pods is not bound by that: it needs only more gateway nodes.`);
  }
  if (routeMode === "gatewayLoadBalancer" && nodes.countPerZone > 300) {
    risks.push({ severity: "blocker", text: "More than 300 gateway nodes per zone: a GWLB target group allows 300 targets per zone (AWS docs)." });
  }

  // Costs, a month.
  const natMonthly = natGateways * (region.nat_gateway_per_hour + region.public_ipv4_per_hour) * HOURS_PER_MONTH +
    gbPerMonth * region.nat_gateway_per_gb;
  const slots = nodes.countPerZone * zones;
  const ipv4 = input.byoip ? 0 : slots * region.public_ipv4_per_hour * HOURS_PER_MONTH;
  const compute = placement === "dedicated" ? nodes.monthlyPerZone * zones : 0;
  let gwlb = 0;
  if (routeMode === "gatewayLoadBalancer") {
    // One GLCU covers 1 GB processed in an hour; the GLCU charge assumes bytes
    // are the largest of its dimensions (see notes).
    gwlb = zones * (region.gwlb_per_hour + region.gwlb_endpoint_per_hour) * HOURS_PER_MONTH +
      gbPerMonth * routedShare * (region.gwlb_per_glcu_hour + region.gwlb_endpoint_per_gb);
    notes.push("GWLB capacity units are billed on the largest of 1 GB/hour processed, 600 new flows/s, or 60,000 active flows; this assumes bytes dominate. Many short flows cost more.");
  }
  const natterjackMonthly = ipv4 + compute + gwlb;
  const saving = natMonthly - natterjackMonthly;

  for (const r of rules) for (const item of r.risks || []) risks.push(item);
  for (const item of guidance.always) risks.push(item);
  if (!production) notes.push("Development only: one gateway node per zone; a node failure moves that zone's egress to another zone until the slot is repaired.");

  const seen = new Set();
  const unique = risks.filter((r) => !seen.has(r.text) && seen.add(r.text));
  risks.length = 0;
  risks.push(...unique);
  risks.sort((a, b) => SEVERITY[a.severity] - SEVERITY[b.severity]);
  const blocked = risks.some((r) => r.severity === "blocker");
  let verdict;
  if (blocked) verdict = "not-recommended";
  else if (saving <= 0) verdict = "not-recommended";
  else if (risks.some((r) => r.severity === "condition")) verdict = "recommended-with-conditions";
  else verdict = "recommended";

  const headline = {
    "recommended": "Natterjack fits",
    "recommended-with-conditions": "Natterjack fits, with conditions",
    "not-recommended": blocked ? "Not as configured: resolve the blockers first" : "Keep the NAT gateway: Natterjack would cost more",
  }[verdict];

  return {
    verdict, headline,
    placement, placementRequired: required, routeMode,
    traffic: { gbPerMonth, peakGbps, peakPerZone, routedPeakPerZone, routedShare },
    nodes: {
      type: nodes.instance.type, perNodeGbps: nodes.perNodeGbps,
      perZone: nodes.countPerZone, total: nodes.countPerZone * zones,
      spare, arch: nodes.instance.arch,
    },
    cost: {
      nat: natMonthly, natterjack: natterjackMonthly, saving,
      savingPct: natMonthly > 0 ? saving / natMonthly : 0,
      parts: { ipv4, compute, gwlb },
    },
    failover: measured,
    frameworks: rules.map((r) => ({ id: r.id, name: r.name, placement: r.placement, summary: r.summary, sources: r.sources })),
    risks, notes,
  };
}
