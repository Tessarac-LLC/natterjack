---
title: Verifying a release
linkTitle: Verify a release
weight: 10
description: Check that the chart, images and CLI you install were built from this repository by its release workflow.
---

Every release is built by the
[release workflow](https://github.com/Tessarac-LLC/natterjack/blob/main/.github/workflows/release.yml)
from a protected tag. From v1.2.12 on, it publishes the images and chart to
two registries: GitHub's, `ghcr.io/tessarac-llc`, and Quay.io,
`quay.io/tessarac`, which has IPv6 addresses (see
[Mirroring releases](../../mirror/#who-needs-it)); earlier releases are on
`ghcr.io` only.
The copy on Quay.io is the same bytes under the same digests. The workflow
signs the images and chart in both registries with Sigstore, without a
long-lived key, under the workflow's own identity, and records SLSA build
provenance for every image, the chart and each CLI archive. You need
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) and the
[GitHub CLI](https://cli.github.com/), and
[crane](https://github.com/google/go-containerregistry/tree/main/cmd/crane)
to check a `latest` tag.

The release notes list each image by digest. Set the tag you install, and
the registry you install from:

```sh
TAG=v1.2.14
REGISTRY=ghcr.io/tessarac-llc   # or quay.io/tessarac, from v1.2.12
```

From the first release after v1.2.14, each image's `latest` tag names the
newest stable release. The signature names the release's own tag, not
`latest`, so verify a `latest` image as the release it is: set `TAG` to the
newest release, check `latest` is that release's digest, verify that
release below, then pull by the digest you checked, since `latest` moves.

```sh
for image in natterjack-controller natterjack-agent natterjack; do
  latest="$(crane digest "$REGISTRY/$image:latest")"
  if [ "$latest" = "$(crane digest "$REGISTRY/$image:$TAG")" ]; then
    echo "OK: $image:latest is $TAG, $REGISTRY/$image@$latest"
  else
    echo "NOT $TAG: $image:latest is $latest; set TAG to the release it is"
  fi
done
```

## Images

```sh
for image in natterjack-controller natterjack-agent natterjack; do
  cosign verify "$REGISTRY/$image:$TAG" \
    --certificate-identity "https://github.com/Tessarac-LLC/natterjack/.github/workflows/release.yml@refs/tags/$TAG" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  gh attestation verify "oci://$REGISTRY/$image:$TAG" --repo Tessarac-LLC/natterjack \
    --signer-workflow Tessarac-LLC/natterjack/.github/workflows/release.yml --source-ref "refs/tags/$TAG"
done
```

`cosign verify` proves the signature; `gh attestation verify` proves the
image was built from that repository by the release workflow, from that
tag. Without `--signer-workflow` it would accept an attestation from any
workflow in the repository. `gh attestation verify` finds the attestation
through GitHub's API by the image's digest, which is the same in both
registries. Each registry also stores the attestation beside the image:
`--bundle-from-oci` reads it from there, for a machine that cannot reach
GitHub's API, but then `gh` cannot tell whether the repository has been
renamed since, which the API lookup can. Each image also carries an SPDX
SBOM:

```sh
cosign download sbom "$REGISTRY/natterjack-agent:$TAG"
```

## Chart

```sh
cosign verify "$REGISTRY/charts/natterjack:${TAG#v}" \
  --certificate-identity "https://github.com/Tessarac-LLC/natterjack/.github/workflows/release.yml@refs/tags/$TAG" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify "oci://$REGISTRY/charts/natterjack:${TAG#v}" --repo Tessarac-LLC/natterjack \
  --signer-workflow Tessarac-LLC/natterjack/.github/workflows/release.yml --source-ref "refs/tags/$TAG"
```

The chart pins every image by digest, so a verified chart installs only
verified images. Installed from Quay.io, the chart still names
`ghcr.io/tessarac-llc` repositories; set the three repositories to Quay.io's
([Installing](../../install/#on-an-ipv6-cluster)) and keep the chart's
digests, so the nodes pull from Quay.io exactly the bytes you verified.

## CLI archives

From the [release page](https://github.com/Tessarac-LLC/natterjack/releases),
download the archive for your system and `SHA256SUMS`, then:

```sh
sha256sum --ignore-missing -c SHA256SUMS
gh attestation verify "natterjack_${TAG}_linux_amd64.tar.gz" --repo Tessarac-LLC/natterjack \
  --signer-workflow Tessarac-LLC/natterjack/.github/workflows/release.yml --source-ref "refs/tags/$TAG"
```

On macOS use `shasum -a 256 --ignore-missing -c SHA256SUMS`.
