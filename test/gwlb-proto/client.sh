#!/bin/bash
# The client: no route to the internet but the one under test. It installs
# the probe; packages come through the S3 endpoint.
set -euxo pipefail
dnf -y install iperf3
cat >/usr/local/bin/probe.py <<'PY'
${probe}
PY
chmod 0755 /usr/local/bin/probe.py
touch /var/lib/njp-ready
