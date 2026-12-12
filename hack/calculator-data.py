#!/usr/bin/env python3
"""Writes site/data/calculator/aws.json: the AWS figures the sizing calculator uses.

Reads, through the AWS CLI with whatever credentials are configured (read-only
calls only):

- EC2 instance types (describe-instance-types, us-east-1): vCPUs, architecture,
  network interfaces, and baseline/peak network bandwidth summed over cards;
- on-demand Linux prices per region (Price List API);
- NAT gateway, Gateway Load Balancer, GWLB endpoint and public IPv4 prices
  per region (Price List API).

usage: hack/calculator-data.py [--families c7i,m7g,...] [--out PATH]
"""
import argparse
import datetime
import json
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

FAMILIES = "c7i,c7i-flex,c7g,c7gn,c8g,c6in,m7i,m7i-flex,m7g,m8g,r7i,r7g,r8g"
# Price List API location names.
REGIONS = {
    "us-east-1": "US East (N. Virginia)",
    "us-east-2": "US East (Ohio)",
    "us-west-2": "US West (Oregon)",
    "us-gov-west-1": "AWS GovCloud (US-West)",
    "us-gov-east-1": "AWS GovCloud (US-East)",
}


def aws(*args):
    out = subprocess.run(["aws", *args, "--output", "json"], check=True,
                         capture_output=True, text=True).stdout
    return json.loads(out) if out.strip() else {}


def products(service, location, filters):
    """Every on-demand price dimension (description, unit, USD) matching the filters."""
    f = [f"Type=TERM_MATCH,Field=location,Value={location}"]
    f += [f"Type=TERM_MATCH,Field={k},Value={v}" for k, v in filters.items()]
    rows, token = [], None
    while True:
        extra = ["--next-token", token] if token else []
        page = aws("pricing", "get-products", "--region", "us-east-1", "--service-code", service,
                   "--max-results", "100", "--filters", *f, *extra)
        for p in page.get("PriceList", []):
            d = json.loads(p)
            for t in d["terms"].get("OnDemand", {}).values():
                for pd in t["priceDimensions"].values():
                    usd = float(pd["pricePerUnit"].get("USD", "0"))
                    rows.append((pd["description"], pd["unit"], usd, d["product"]["attributes"]))
        token = page.get("NextToken")
        if not token:
            return rows


def one(rows, what, unit, match=lambda desc, attrs: True):
    """The single positive price with this unit that `match` accepts; fails otherwise."""
    hits = sorted({usd for desc, u, usd, attrs in rows if u == unit and usd > 0 and match(desc, attrs)})
    if len(hits) != 1:
        sys.exit(f"{what}: expected one {unit} price, found {hits}")
    return hits[0]


def gateway_prices(location):
    nat = products("AmazonEC2", location, {"productFamily": "NAT Gateway"})
    # The standard (zonal) NAT gateway, not the provisioned-bandwidth or regional rows.
    std = lambda d, a: "provisioned" not in d.lower() and "regional" not in d.lower()  # noqa: E731
    gwlb = products("AWSELB", location, {"productFamily": "Load Balancer-Gateway"})
    vpce = products("AmazonVPC", location, {"productFamily": "VpcEndpoint"})
    gwlbe = lambda d, a: "GWLBE" in a.get("usagetype", "") or "Gateway Load Balancer" in d  # noqa: E731
    ipv4 = products("AmazonVPC", location, {"group": "VPCPublicIPv4Address"})
    return {
        "nat_gateway_per_hour": one(nat, f"{location} NAT gateway", "Hrs", std),
        "nat_gateway_per_gb": one(nat, f"{location} NAT gateway", "GB", std),
        "gwlb_per_hour": one(gwlb, f"{location} GWLB", "Hrs"),
        "gwlb_per_glcu_hour": one(gwlb, f"{location} GWLB", "LCU-Hrs"),
        "gwlb_endpoint_per_hour": one(vpce, f"{location} GWLB endpoint", "Hrs", gwlbe),
        "gwlb_endpoint_per_gb": one(vpce, f"{location} GWLB endpoint", "GB", gwlbe),
        "public_ipv4_per_hour": one(ipv4, f"{location} public IPv4", "Hrs", lambda d, a: "In-use" in d),
    }


def instance_price(itype, location):
    rows = products("AmazonEC2", location, {
        "instanceType": itype, "operatingSystem": "Linux", "tenancy": "Shared",
        "preInstalledSw": "NA", "capacitystatus": "Used"})
    hrs = sorted({usd for _, u, usd, _ in rows if u == "Hrs" and usd > 0})
    if len(hrs) > 1:
        sys.exit(f"{itype} in {location}: several hourly prices {hrs}")
    return hrs[0] if hrs else None


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--families", default=FAMILIES)
    p.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "..", "site", "data", "calculator", "aws.json"))
    a = p.parse_args()

    pattern = ",".join(f"{f}.*" for f in a.families.split(","))
    types = aws("ec2", "describe-instance-types", "--region", "us-east-1",
                "--filters", f"Name=instance-type,Values={pattern}")["InstanceTypes"]
    # Bare-metal sizes are left out: a gateway is an ordinary node.
    types = [t for t in types if not t["InstanceType"].split(".")[1].startswith("metal")]

    instances = []
    for t in types:
        cards = t["NetworkInfo"].get("NetworkCards", [])
        # The instance's own limit is NetworkPerformance ("200 Gigabit", or
        # "Up to 12.5 Gigabit" for burstable sizes). Cards' figures are per
        # card, so on multi-card types their sum overstates the instance
        # (c6in.32xlarge: two 200 Gbps cards, 200 Gbps instance).
        perf = re.search(r"([\d.]+)\s*Gigabit", t["NetworkInfo"]["NetworkPerformance"])
        cap = float(perf.group(1)) if perf else float("inf")
        instances.append({
            "type": t["InstanceType"],
            "vcpus": t["VCpuInfo"]["DefaultVCpus"],
            "arch": "arm64" if "arm64" in t["ProcessorInfo"]["SupportedArchitectures"] else "amd64",
            "network_interfaces": t["NetworkInfo"]["MaximumNetworkInterfaces"],
            "baseline_gbps": round(min(cap, sum(c.get("BaselineBandwidthInGbps", 0) for c in cards)), 3),
            "peak_gbps": round(min(cap, sum(c.get("PeakBandwidthInGbps", 0) for c in cards)), 3),
            "price_per_hour": {},
        })

    with ThreadPoolExecutor(8) as pool:
        jobs = {(i["type"], r): pool.submit(instance_price, i["type"], loc)
                for i in instances for r, loc in REGIONS.items()}
        gw = {r: pool.submit(gateway_prices, loc) for r, loc in REGIONS.items()}
        for i in instances:
            for r in REGIONS:
                price = jobs[(i["type"], r)].result()
                if price is not None:
                    i["price_per_hour"][r] = price
        regions = {r: dict(name=loc, **gw[r].result()) for r, loc in REGIONS.items()}

    instances.sort(key=lambda i: (i["type"].split(".")[0], i["vcpus"]))
    doc = {
        "retrieved": datetime.date.today().isoformat(),
        "source": "AWS EC2 DescribeInstanceTypes (us-east-1) and the AWS Price List API; on-demand, Linux, shared tenancy, USD",
        "regions": regions,
        "instances": instances,
    }
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w") as f:
        json.dump(doc, f, indent=1, sort_keys=True)
        f.write("\n")
    print(f"wrote {a.out}: {len(instances)} instance types, {len(regions)} regions")


if __name__ == "__main__":
    main()
