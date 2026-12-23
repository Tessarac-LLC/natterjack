---
title: Mirroring releases
linkTitle: Mirror releases
weight: 19
description: Keep your own copy of every release, so a broken egress never stands between you and the fix.
---

Once Natterjack carries a cluster's egress, it also carries the way to
repair Natterjack. The chart and images are published on GitHub's
container registry, `ghcr.io`. A node that pulls them from there goes out
through Natterjack's gateways. If the gateways stop working, or a release
has a bug that breaks egress, the fixed release sits on the other side of
the thing that is broken. Without a copy inside your AWS account, the only
way back is to create a NAT gateway again (see
[Rolling back](../migrate/#rolling-back-after-the-nat-gateways-are-gone)),
under pressure, during an outage.

**Set up a mirror before you remove the NAT gateways**: a scheduled job,
running outside the path Natterjack controls, that verifies each new
release and copies it into ECR in the cluster's account and region. Nodes
then pull from ECR through VPC endpoints, which never pass through
Natterjack, and you install and upgrade from that copy.

## Who needs it

Every cluster whose only egress is Natterjack, IPv4 and IPv6 alike.

`ghcr.io` has no IPv6 address (it publishes no `AAAA` record). On an IPv4
cluster, a pull from it leaves through a gateway. On an IPv6 cluster, the
pull goes through NAT64, which in a cluster without a NAT gateway is
Natterjack's (see [IPv6 and NAT64](../nat64/)). The egress-only internet
gateway that carries an IPv6 cluster's native IPv6 traffic cannot reach
`ghcr.io`. Either way, the pull depends on Natterjack.

A cluster that keeps a NAT gateway for its bootstrap route does not depend on
Natterjack to reach `ghcr.io`, but a mirror still protects it from an outage
at GitHub and pins what it runs to bytes you hold.

## What to mirror

| What | Where it is published | Mirror it when |
| --- | --- | --- |
| Controller image | `ghcr.io/tessarac-llc/natterjack-controller` | Always |
| Agent image | `ghcr.io/tessarac-llc/natterjack-agent` | Always |
| `natterjack` image (`helm test`, [doctor](../doctor/)) | `ghcr.io/tessarac-llc/natterjack` | Always: `natterjack doctor` is how you check a repair |
| Helm chart | `oci://ghcr.io/tessarac-llc/charts/natterjack` | Always, if anything inside the VPC runs `helm` (a CI runner, an Argo CD or Flux controller). A laptop outside the VPC can still reach `ghcr.io`, but installing from the mirror keeps one source for both |
| Terraform module, CloudFormation templates, CLI archives | `github.com/Tessarac-LLC/natterjack` | Only if the machine that applies them is inside a VPC whose egress is Natterjack. `github.com` has no IPv6 address either |

The chart pins every image by digest, and the copy keeps each digest. A
chart installed from the mirror therefore runs only the image bytes that
were signed at release, whatever registry serves them.

## How it fits together

1. **ECR repositories** in the cluster's account and region, one per image
   and one for the chart, with immutable tags so nothing overwrites a
   release once copied, and no lifecycle rule that expires releases: an
   older release is your rollback.
2. **VPC endpoints** so nodes reach ECR without the internet: the S3
   gateway endpoint and the `ecr.api` and `ecr.dkr` interface endpoints
   (the full list for a cluster with no NAT gateway is in
   [Installing](../install/#a-new-cluster-with-no-nat-gateway)).
3. **A scheduled sync job** that runs where Natterjack does not carry its
   traffic: an AWS CodeBuild project with no VPC configuration, a hosted CI
   runner that reaches AWS with OIDC, or a VPC with its own NAT gateway. It
   verifies each new release on `ghcr.io` and copies it to ECR. Run it hourly:
   a release is then in the mirror before you need it.
4. **Install and upgrade from the mirror**, always, not only when something
   is broken.
5. **An alarm** on the job's failures, so the mirror never falls behind
   silently.

### Why not an ECR pull-through cache

A pull-through cache fetches an image from the upstream on first pull, and
AWS documents that "if you've configured Amazon ECR to use an interface VPC
endpoint using AWS PrivateLink then you need to ensure the first pull has a
route to the internet"
([pull through cache](https://docs.aws.amazon.com/AmazonECR/latest/userguide/pull-through-cache.html)).
A release that fixes a broken egress is a first pull, needed exactly when that
route is broken. A cache rule for `ghcr.io` also needs a GitHub access token
stored in Secrets Manager, and it caches whatever the upstream serves
without checking signatures first. The sync job copies a release only after
verifying it, and before anyone needs it.

## The repositories

```hcl
locals {
  natterjack_mirror = toset([
    "natterjack-controller",
    "natterjack-agent",
    "natterjack",
    "charts/natterjack",
  ])
}

resource "aws_ecr_repository" "natterjack" {
  for_each             = local.natterjack_mirror
  name                 = each.value
  image_tag_mutability = "IMMUTABLE"
}
```

Give the sync job a role that may push only to these repositories:
`ecr:GetAuthorizationToken` (which takes no resource), and on the four
repositories `ecr:BatchCheckLayerAvailability`, `ecr:BatchGetImage`,
`ecr:CompleteLayerUpload`, `ecr:DescribeImages`,
`ecr:GetDownloadUrlForLayer`, `ecr:InitiateLayerUpload`,
`ecr:UploadLayerPart` and `ecr:PutImage`. Nodes need only pull access: a
node role with the AWS managed policy `AmazonEC2ContainerRegistryPullOnly`
(or `AmazonEC2ContainerRegistryReadOnly`) already has it.

## The sync job

The job needs [crane](https://github.com/google/go-containerregistry/blob/main/cmd/crane/README.md),
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/), the
[GitHub CLI](https://cli.github.com/) with a token in `GH_TOKEN`, `helm`,
and the AWS CLI. For each chart version on `ghcr.io` that the mirror lacks,
it verifies the images and the chart as [Verifying a
release](../security/verify/) does, copies each by the digest it verified,
then checks that every image the mirrored chart pins is in the mirror. The
chart goes last, so a chart in the mirror means its images are there too.

```sh
#!/usr/bin/env bash
# Mirror every Natterjack release from ghcr.io into ECR, after verifying it.
set -euo pipefail

: "${MIRROR:?set MIRROR to <account>.dkr.ecr.<region>.amazonaws.com}"
SRC=ghcr.io/tessarac-llc
WF=Tessarac-LLC/natterjack/.github/workflows/release.yml
region="$(cut -d. -f4 <<<"$MIRROR")"

aws ecr get-login-password --region "$region" | crane auth login "$MIRROR" -u AWS --password-stdin
aws ecr get-login-password --region "$region" | helm registry login "$MIRROR" -u AWS --password-stdin

verify() { # verify REF@DIGEST TAG
  cosign verify "$1" \
    --certificate-identity "https://github.com/$WF@refs/tags/$2" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null
  gh attestation verify "oci://$1" --repo Tessarac-LLC/natterjack \
    --signer-workflow "$WF" --source-ref "refs/tags/$2" >/dev/null
}

copy() { # copy REPO DIGEST TAG: copy once; tags in the mirror are immutable
  local have
  if have="$(crane digest "$MIRROR/$1:$3" 2>/dev/null)"; then
    [[ "$have" == "$2" ]] || { echo "$MIRROR/$1:$3 is $have, not $2" >&2; exit 1; }
  else
    crane copy "$SRC/$1@$2" "$MIRROR/$1:$3"
  fi
}

for version in $(crane ls "$SRC/charts/natterjack" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+$'); do
  tag="v$version"
  if crane digest "$MIRROR/charts/natterjack:$version" >/dev/null 2>&1; then
    continue # the chart goes last, so this release is complete
  fi
  echo "mirroring $tag"
  for image in natterjack-controller natterjack-agent natterjack; do
    digest="$(crane digest "$SRC/$image:$tag")"
    verify "$SRC/$image@$digest" "$tag"
    copy "$image" "$digest" "$tag"
  done
  digest="$(crane digest "$SRC/charts/natterjack:$version")"
  verify "$SRC/charts/natterjack@$digest" "$tag"
  # Every image the chart pins (three) must already be in the mirror.
  pinned="$(helm show values "oci://$SRC/charts/natterjack@$digest" |
    awk '$1 == "repository:" { r = $2 } $1 == "digest:" && $2 ~ /^sha256:/ { print r "@" $2 }')"
  [[ "$(grep -c . <<<"$pinned")" == 3 ]] || { echo "chart $version pins: $pinned" >&2; exit 1; }
  while read -r ref; do
    crane manifest "$MIRROR/${ref#"$SRC/"}" >/dev/null
  done <<<"$pinned"
  copy charts/natterjack "$digest" "$version"
done
```

The script stops at the first failure, before the chart of a release it
could not verify reaches the mirror; the next run tries that release again.
Alarm on any failed run.

To mirror only some releases, filter the versions: for example
`grep -E '^1\.'` to stay on one major version.

## Install and upgrade from the mirror

Keep the mirror's repositories in a values file:

```yaml
# mirror.yaml
controller:
  image:
    repository: <account>.dkr.ecr.<region>.amazonaws.com/natterjack-controller
agent:
  image:
    repository: <account>.dkr.ecr.<region>.amazonaws.com/natterjack-agent
doctor:
  image:
    repository: <account>.dkr.ecr.<region>.amazonaws.com/natterjack
```

Set only the repositories. The chart's own digests stay, so a mirror that
served different bytes would fail the pull instead of running them.

```sh
helm install natterjack oci://<account>.dkr.ecr.<region>.amazonaws.com/charts/natterjack \
  --version 1.2.11 --namespace natterjack --create-namespace \
  --values mirror.yaml \
  --set clusterName=prod-east --set controller.aws.region=us-east-1
```

Upgrade with the same `--values mirror.yaml` and the new `--version`. Then:

```sh
helm test natterjack --namespace natterjack --logs
```

runs `natterjack doctor` from the mirrored image, which proves the nodes can
pull from the mirror as well as that the install is healthy.

## When Natterjack is what is broken

1. Nodes keep pulling Natterjack's images from ECR through the VPC
   endpoints, so restarted and new nodes still start the agent.
2. The sync job, which does not depend on Natterjack, copies a fixed
   release into the mirror within the hour of its publication. Run the job
   by hand to have it sooner.
3. Upgrade from the mirror to the fixed release, or roll back to the last
   release that worked: every earlier release is still in the mirror.
4. Run `helm test` and confirm `GO`.
5. If no release fixes it, put a NAT gateway back as described in
   [Rolling back](../migrate/#rolling-back-after-the-nat-gateways-are-gone).
