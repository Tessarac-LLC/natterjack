#!/bin/bash
# A bench receiver: one iperf3 server per port, 5201 to 5232, so many
# clients can send at once (one iperf3 server runs one test at a time).
set -euxo pipefail
dnf -y install iperf3
sysctl -w net.core.rmem_max=268435456 net.ipv4.tcp_rmem="4096 131072 268435456"
for port in $(seq 5201 5232); do
	cat >"/etc/systemd/system/iperf3-$port.service" <<UNIT
[Unit]
After=network-online.target
[Service]
ExecStart=/usr/bin/iperf3 --server --port $port
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
done
systemctl daemon-reload
for port in $(seq 5201 5232); do systemctl enable --now "iperf3-$port"; done
touch /var/run/natterjack-e2e-ready
