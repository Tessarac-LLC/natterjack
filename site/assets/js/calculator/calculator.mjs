// Binds the calculator form to engine.mjs. The page embeds the data as JSON
// (see layouts/_shortcodes/calculator.html); everything runs in the browser,
// nothing is sent anywhere.
import { calculate, HOURS_PER_MONTH } from "./engine.mjs";

const root = document.getElementById("nj-calc");
const data = JSON.parse(document.getElementById("nj-calc-data").textContent);
const form = root.querySelector("form");
const out = root.querySelector("[data-out]");

const usd = (n) => n.toLocaleString("en-US", { style: "currency", currency: "USD", maximumFractionDigits: 0 });
const num = (v) => (v === "" || v == null ? null : Number(v));

function el(tag, attrs = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") e.className = v;
    else e.setAttribute(k, v);
  }
  for (const c of children) if (c != null) e.append(c);
  return e;
}

// Fill the selects from the data.
const regionSel = form.elements.region;
for (const [id, r] of Object.entries(data.aws.regions)) regionSel.append(el("option", { value: id }, `${r.name} (${id})`));
regionSel.value = "us-east-1";
const nodeSel = form.elements.sharedNodeType;
for (const i of data.aws.instances) {
  nodeSel.append(el("option", { value: i.type }, `${i.type} (${i.vcpus} vCPU, ${i.arch})`));
}
nodeSel.value = "m7i.xlarge";
const fwList = root.querySelector("[data-frameworks]");
for (const id of data.guidance.framework_order) {
  const f = data.guidance.frameworks[id];
  fwList.append(el("label", { class: "nj-calc-check" }, el("input", { type: "checkbox", name: "frameworks", value: id }), " ", f.name));
}
const fwSummary = root.querySelector("[data-frameworks-summary]");

function readInput() {
  const f = form.elements;
  const frameworks = [...form.querySelectorAll("input[name=frameworks]:checked")].map((c) => c.value);
  fwSummary.textContent = frameworks.length
    ? frameworks.map((id) => data.guidance.frameworks[id].name).join(", ")
    : "None";
  const tb = num(f.tbPerMonth.value);
  return {
    kubernetes: f.kubernetes.value,
    environment: f.environment.value,
    frameworks,
    region: f.region.value,
    zones: num(f.zones.value),
    natGateways: num(f.natGateways.value),
    gbPerMonth: tb == null ? null : tb * 1000,
    peakGbps: num(f.peakGbps.value),
    routedShare: num(f.routedShare.value) / 100,
    placement: f.placement.value,
    sharedNodeType: f.sharedNodeType.value,
    routeMode: f.routeMode.value,
    byoip: f.byoip.checked,
  };
}

const VERDICT_CLASS = {
  "recommended": "success",
  "recommended-with-conditions": "warning",
  "not-recommended": "danger",
  "not-applicable": "secondary",
  "need-input": "info",
};
const SEVERITY_LABEL = { blocker: "Blocker", condition: "Condition", note: "Note" };
const MODE = { direct: "Direct (route table to one gateway node)", gatewayLoadBalancer: "Gateway Load Balancer (routed traffic over every gateway node)" };
const PLACEMENT = { shared: "Your existing nodes", dedicated: "Dedicated gateway nodes (own node group, tainted)" };

function table(head, rows) {
  return el("table", { class: "table table-sm" },
    el("thead", {}, el("tr", {}, ...head.map((h) => el("th", { scope: "col" }, h)))),
    el("tbody", {}, ...rows.map((r) => el("tr", {}, ...r.map((c, i) => (i === 0 ? el("th", { scope: "row" }, c) : el("td", {}, c)))))));
}

function render(r) {
  out.replaceChildren();
  out.append(el("div", { class: `alert alert-${VERDICT_CLASS[r.verdict]}`, role: "status" },
    el("strong", {}, r.headline), r.reason ? el("p", { class: "mb-0" }, r.reason) : null));
  if (!r.cost) return;

  const c = r.cost;
  out.append(el("h3", {}, "Cost a month"),
    table(["", "Monthly"], [
      ["NAT gateways today", usd(c.nat)],
      ["Natterjack: public IPv4 for slots", usd(c.parts.ipv4)],
      ["Natterjack: dedicated gateway nodes", usd(c.parts.compute)],
      ["Natterjack: Gateway Load Balancer and endpoints", usd(c.parts.gwlb)],
      ["Natterjack total", usd(c.natterjack)],
      [c.saving >= 0 ? "Saved" : "Extra cost", `${usd(Math.abs(c.saving))} (${Math.round(Math.abs(c.savingPct) * 100)}%), ${usd(Math.abs(c.saving) * 12)} a year`],
    ]),
    el("p", { class: "small" }, `On-demand list prices, ${HOURS_PER_MONTH} hours a month, read from the AWS Price List API on ${data.aws.retrieved}. Internet data transfer out costs the same with either and is left out.`));

  const t = r.traffic;
  out.append(el("h3", {}, "Recommended setup"),
    table(["", ""], [
      ["Gateway placement", PLACEMENT[r.placement]],
      ["Gateway node type", `${r.nodes.type} (${r.nodes.arch}), ${r.nodes.perNodeGbps} Gbps sustained to the internet each`],
      ["Gateway nodes", `${r.nodes.perZone} per zone (${r.nodes.spare ? "including one spare" : "no spare"}), ${r.nodes.total} in all`],
      ["Route mode for non-Kubernetes traffic", MODE[r.routeMode]],
      ["Traffic used", `${Math.round(t.gbPerMonth).toLocaleString("en-US")} GB a month, peak ${t.peakGbps.toFixed(2)} Gbps (${t.peakPerZone.toFixed(2)} per zone, ${t.routedPeakPerZone.toFixed(2)} routed)`],
    ]));

  if (r.risks.length) {
    out.append(el("h3", {}, "Risk factors"),
      el("ul", { class: "nj-calc-risks" }, ...r.risks.map((x) => el("li", { class: `nj-calc-${x.severity}` }, el("strong", {}, `${SEVERITY_LABEL[x.severity]}: `), x.text))));
  }

  if (r.frameworks.length) {
    out.append(el("h3", {}, "Compliance guidance"));
    for (const f of r.frameworks) {
      out.append(el("div", { class: "nj-calc-fw" }, el("h4", {}, f.name), el("p", {}, f.summary),
        el("p", { class: "small" }, "Sources: ", ...f.sources.flatMap((s, i) => [i ? "; " : "", el("a", { href: s.url, rel: "noopener" }, s.label)]))));
    }
  }

  out.append(el("h3", {}, "Measured failover"),
    table(["Failure", "Kubernetes pods (steered)", "Everything else in the subnet (routed)"],
      r.failover.rows.map((x) => [x.failure, x.steered, x.routed])),
    el("p", { class: "small" }, `${r.failover.note} ${r.failover.nat_gateway}`));

  if (r.notes.length) out.append(el("h3", {}, "Assumptions"), el("ul", {}, ...r.notes.map((n) => el("li", {}, n))));
  out.append(el("div", { class: "alert alert-secondary small" }, data.guidance.disclaimer));
}

function update() {
  const input = readInput();
  root.querySelector("[data-shared-only]").hidden = input.placement === "dedicated";
  try {
    render(calculate(input, data));
  } catch (e) {
    out.replaceChildren(el("div", { class: "alert alert-danger" }, `The calculator could not run: ${e.message}`));
  }
}

form.addEventListener("input", update);
form.addEventListener("change", update);
form.addEventListener("submit", (e) => e.preventDefault());
update();
