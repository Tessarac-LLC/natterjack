// node --test site/assets/js/calculator/
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { averageGbps, calculate, cheapestDedicated, internetGbps } from "./engine.mjs";

const load = (f) => JSON.parse(readFileSync(new URL(`../../../data/calculator/${f}`, import.meta.url)));
const data = { aws: load("aws.json"), guidance: load("guidance.json"), measured: load("measured.json") };
const inst = (t) => data.aws.instances.find((i) => i.type === t);

const base = {
  kubernetes: "eks", environment: "production", frameworks: [], region: "us-east-1",
  zones: 3, natGateways: 3, gbPerMonth: 10000, peakGbps: null, routedShare: 0,
  placement: "shared", sharedNodeType: "m7i.large", routeMode: "auto", byoip: false,
};
const run = (over) => calculate({ ...base, ...over }, data);

test("internet bandwidth per instance follows AWS's internet gateway rules", () => {
  assert.equal(internetGbps(inst("c7i.large")), 0.781); // baseline below the 5 Gbps cap
  assert.equal(internetGbps(inst("c7i.4xlarge")), 5); // 16 vCPUs: capped at 5
  assert.equal(internetGbps(inst("c7i.16xlarge")), 12.5); // 64 vCPUs: half of 25
  assert.equal(internetGbps(inst("c7i.8xlarge")), 5); // exactly 32: the smaller rule
});

test("not applicable without Kubernetes on AWS", () => {
  assert.equal(run({ kubernetes: "none" }).verdict, "not-applicable");
  assert.equal(run({ kubernetes: "other-cloud" }).verdict, "not-applicable");
});

test("asks for traffic or a node type instead of guessing", () => {
  assert.equal(run({ gbPerMonth: null, peakGbps: null }).verdict, "need-input");
  assert.equal(run({ sharedNodeType: "no.such" }).verdict, "need-input");
});

test("matches the cost page: 3 zones, 10 TB a month", () => {
  // site/content/docs/cost: NAT gateways $559.50, Natterjack (2 slots per zone) $21.90.
  const r = run({});
  assert.equal(r.cost.nat.toFixed(2), "559.50");
  assert.equal(r.cost.natterjack.toFixed(2), "21.90");
  assert.equal(r.nodes.perZone, 2);
  assert.equal(r.verdict, "recommended-with-conditions"); // the agent's privileges are always a condition
});

test("BYOIP removes the public IPv4 charge", () => {
  assert.equal(run({ byoip: true }).cost.natterjack, 0);
});

test("estimates the missing figure and says so", () => {
  const r = run({ gbPerMonth: null, peakGbps: 3 });
  assert.ok(r.notes.some((n) => n.includes("estimated from the peak")));
  assert.ok(Math.abs(r.traffic.gbPerMonth - (1 * 730 * 3600) / 8) < 1e-6); // 3 Gbps peak / 3 = 1 Gbps average
  const s = run({});
  assert.ok(s.notes.some((n) => n.includes("Peak estimated")));
  assert.ok(Math.abs(s.traffic.peakGbps - averageGbps(10000) * 3) < 1e-12);
});

test("development runs one gateway node per zone", () => {
  assert.equal(run({ environment: "development" }).nodes.perZone, 1);
});

test("production never runs fewer than two gateway nodes per zone", () => {
  assert.equal(run({ placement: "dedicated", gbPerMonth: 10 }).nodes.perZone, 2);
});

test("federal frameworks on shared nodes are a condition to validate, not a blocker", () => {
  // No cited control names Kubernetes nodes: dedicated nodes are a strong
  // recommendation, shared nodes need the assessor's acceptance.
  for (const fw of ["fedramp_high", "il4", "il5"]) {
    const r = run({ frameworks: [fw] });
    assert.equal(r.verdict, "recommended-with-conditions", fw);
    assert.ok(r.risks.some((x) => x.severity === "condition" && x.text.includes("recommends dedicated")), fw);
    assert.equal(run({ frameworks: [fw], placement: "auto" }).placement, "dedicated", fw);
  }
});

test("PCI on shared nodes is a condition, not a blocker", () => {
  const r = run({ frameworks: ["pci"] });
  assert.equal(r.verdict, "recommended-with-conditions");
  assert.ok(r.risks.some((x) => x.text.includes("dedicated gateway nodes")));
});

test("the strictest selected framework sets placement", () => {
  const r = run({ frameworks: ["soc2", "il5"], placement: "auto" });
  assert.equal(r.placementRequired, "dedicated-recommended");
});

test("routed traffic one gateway node carries stays in direct mode", () => {
  const r = run({ frameworks: ["fedramp_moderate"], placement: "dedicated", routedShare: 0.5 });
  assert.equal(r.routeMode, "direct");
  const commercial = run({ placement: "dedicated", routedShare: 0.5 });
  assert.equal(commercial.routeMode, "direct");
  assert.ok(!commercial.risks.some((x) => x.text.includes("not released")));
  assert.ok(commercial.risks.some((x) => x.text.includes("about 3 s after the gateway stops")));
});

// In direct mode the route's gateway carries all routed traffic plus its
// share of the steered traffic, spread over the zone's gateways.
const shared4x = { placement: "shared", sharedNodeType: "c7i.4xlarge", zones: 3, gbPerMonth: 100000 };
const directBlocked = (r) => r.risks.some((x) => x.severity === "blocker" && x.text.includes("In direct mode"));

test("the route's gateway counts its share of steered traffic, not only routed traffic", () => {
  // 15 Gbps a zone, 4.5 routed: under one node's 5 Gbps alone, but the
  // route's gateway also takes 10.5 / 3 of the steered traffic.
  for (const over of [{ peakGbps: 45, routedShare: 0.3 }, { peakGbps: 150, routedShare: 0.1 }]) {
    const auto = run({ ...shared4x, ...over });
    assert.equal(auto.routeMode, "gatewayLoadBalancer", JSON.stringify(over));
    assert.ok(!directBlocked(auto));
    const direct = run({ ...shared4x, ...over, routeMode: "direct" });
    assert.equal(direct.routeMode, "direct");
    assert.ok(directBlocked(direct), JSON.stringify(over));
  }
  // 4.5 Gbps routed fits one node, so more nodes would help; 5 Gbps routed
  // (150 at 10%) fills one alone, so they would not.
  const blocker = (over) => run({ ...shared4x, ...over, routeMode: "direct" }).risks.find((x) => x.severity === "blocker").text;
  assert.match(blocker({ peakGbps: 45, routedShare: 0.3 }), /more gateway nodes/);
  assert.doesNotMatch(blocker({ peakGbps: 150, routedShare: 0.1 }), /more gateway nodes/);
});

test("direct mode holds while the route's gateway fits, up to the boundary", () => {
  // 9 Gbps a zone on 5 Gbps nodes: 3 nodes, 2 with the spare down. The
  // route's gateway carries r + (9 - r) / 2, so 0.9 Gbps routed is 4.95.
  const under = run({ ...shared4x, peakGbps: 27, routedShare: 0.1 });
  assert.equal(under.nodes.perZone, 3);
  assert.equal(under.routeMode, "direct");
  assert.ok(!directBlocked(run({ ...shared4x, peakGbps: 27, routedShare: 0.1, routeMode: "direct" })));
  // 1.8 Gbps routed is 5.4: over.
  const over = run({ ...shared4x, peakGbps: 27, routedShare: 0.2 });
  assert.equal(over.routeMode, "gatewayLoadBalancer");
  assert.ok(directBlocked(run({ ...shared4x, peakGbps: 27, routedShare: 0.2, routeMode: "direct" })));
  // No routed traffic: steered traffic alone never forces the load balancer.
  assert.equal(run({ ...shared4x, peakGbps: 150, routedShare: 0 }).routeMode, "direct");
});

test("routed traffic beyond one node in direct mode is a blocker", () => {
  const r = run({ routeMode: "direct", routedShare: 1, peakGbps: 30, gbPerMonth: 100000 });
  assert.ok(r.risks.some((x) => x.severity === "blocker" && x.text.includes("direct mode")));
  assert.equal(r.verdict, "not-recommended");
});

test("reaches a NAT gateway's 100 Gbps per zone with dedicated nodes behind the GWLB", () => {
  const r = run({ placement: "dedicated", peakGbps: 300, gbPerMonth: 2_000_000, routedShare: 1 });
  assert.equal(r.routeMode, "gatewayLoadBalancer");
  assert.ok(r.nodes.perZone * r.nodes.perNodeGbps >= 100 + r.nodes.perNodeGbps - 1e-9); // peak plus one spare
  assert.ok(!r.risks.some((x) => x.severity === "blocker"));
});

test("only routed traffic through the endpoint is bound by 100 Gbps per zone", () => {
  // 303 Gbps over 3 zones, all from pods: steered traffic scales with nodes.
  const steered = run({ placement: "dedicated", peakGbps: 303, gbPerMonth: 2_000_000, routedShare: 0 });
  assert.ok(!steered.risks.some((x) => x.severity === "blocker"));
  assert.ok(steered.notes.some((n) => n.includes("several per zone")));
  const routed = run({ placement: "dedicated", peakGbps: 303, gbPerMonth: 2_000_000, routedShare: 1 });
  assert.ok(routed.risks.some((x) => x.severity === "blocker" && x.text.includes("endpoint's 100 Gbps")));
});

test("negative or non-numeric figures count as not entered", () => {
  assert.equal(run({ gbPerMonth: -10, peakGbps: null }).verdict, "need-input");
  assert.equal(run({ gbPerMonth: Number.NaN, peakGbps: -1 }).verdict, "need-input");
  const r = run({ natGateways: -3, routedShare: Number.NaN });
  assert.ok(r.cost.nat >= 0);
});

test("the headline names blockers before cost", () => {
  const r = run({ routeMode: "direct", routedShare: 1, peakGbps: 30, gbPerMonth: 10, placement: "dedicated" });
  assert.ok(r.cost.saving < 0);
  assert.match(r.headline, /blockers/);
});

test("overlapping frameworks do not repeat a risk", () => {
  const r = run({ frameworks: ["fedramp_moderate", "fedramp_high", "pci"] });
  const texts = r.risks.map((x) => x.text);
  assert.equal(new Set(texts).size, texts.length);
});

test("multi-card instances are capped at the instance's own bandwidth", () => {
  // c6in.32xlarge: two 200 Gbps cards, a 200 Gbps instance (EC2 NetworkPerformance).
  assert.equal(inst("c6in.32xlarge").baseline_gbps, 200);
  assert.equal(internetGbps(inst("c6in.32xlarge")), 100);
});

test("keeps the NAT gateway when Natterjack would cost more", () => {
  // Almost no traffic, dedicated nodes: their instances cost more than the NAT gateways.
  const r = run({ placement: "dedicated", gbPerMonth: 10, natGateways: 1 });
  assert.ok(r.cost.saving < 0);
  assert.equal(r.verdict, "not-recommended");
  assert.match(r.headline, /cost more/);
});

test("the cheapest dedicated type minimises the zone's monthly cost", () => {
  const best = cheapestDedicated(data.aws.instances, "us-east-1", 40, 1, data.guidance.dedicated_families);
  for (const i of data.aws.instances) {
    if (!data.guidance.dedicated_families.includes(i.type.split(".")[0])) continue;
    const p = i.price_per_hour["us-east-1"];
    if (p === undefined) continue;
    const n = Math.max(1, Math.ceil(40 / internetGbps(i))) + 1;
    assert.ok(best.monthlyPerZone <= n * p * 730 + 1e-9, `${i.type} is cheaper`);
  }
});

test("GovCloud uses GovCloud prices", () => {
  const r = run({ region: "us-gov-west-1" });
  assert.equal(r.cost.nat.toFixed(2), (3 * (0.054 + 0.005) * 730 + 10000 * 0.054).toFixed(2));
});

test("every framework names its sources and a known placement", () => {
  for (const [id, f] of Object.entries(data.guidance.frameworks)) {
    assert.ok(f.name && f.summary, id);
    assert.ok(["shared", "dedicated-recommended", "dedicated"].includes(f.placement), id);
    assert.ok(f.sources.length > 0 && f.sources.every((s) => s.url.startsWith("https://")), id);
  }
  assert.deepEqual([...data.guidance.framework_order].sort(), Object.keys(data.guidance.frameworks).sort());
  assert.throws(() => run({ frameworks: ["nope"] }), /unknown framework/);
});
