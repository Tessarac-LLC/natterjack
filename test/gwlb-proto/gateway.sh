#!/bin/bash
# A prototype gateway: AWS's gwlbtun, built from a pinned commit, terminates
# the load balancer's GENEVE; the kernel translates the source and sends the
# flow out of this host's own interface ("two-arm" NAT). `njp` switches what
# a test varies: how replies return, which address the source becomes, which
# addresses this host holds, and a timed blackhole that stands in for death.
# Rendered by Terraform: $${...} is a literal shell expansion.
set -euxo pipefail

dnf -y install gcc gcc-c++ cmake make git iptables-nft nftables conntrack-tools tcpdump jq

git clone https://github.com/aws-samples/aws-gateway-load-balancer-tunnel-handler.git /opt/gwlbtun
cd /opt/gwlbtun
# shellcheck disable=SC2154 # Terraform's templatefile fills it in.
git checkout --detach "${commit}"
cmake . && make -j"$(nproc)"
install -m 0755 gwlbtun /usr/local/bin/gwlbtun

cat >/etc/sysctl.d/90-njp.conf <<'EOF'
net.ipv4.ip_forward = 1
net.ipv4.conf.all.rp_filter = 0
net.ipv4.conf.default.rp_filter = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
EOF
# Amazon Linux's systemd sets rp_filter=2 on each new interface
# (50-default.conf's net.ipv4.conf.*), asynchronously, after gwlbtun creates
# its tunnel: if it lands after the hook it drops every decapsulated packet
# as a reverse-path failure. A later file with the same glob wins the race.
cat >/etc/sysctl.d/99-njp-rp-filter.conf <<'EOF'
net.ipv4.conf.*.rp_filter = 0
EOF
sysctl --system

mkdir -p /etc/njp /run/njp
echo direct >/etc/njp/return
echo masq >/etc/njp/snat

cat >/usr/local/bin/njp <<'EOF'
#!/bin/bash
# njp apply | return direct|gwlb | snat masq|<address> | addip <address> |
#   delip <address> | blackhole <seconds> | now | log
set -euo pipefail
out="$(ip route show default | awk '{print $5; exit}')"
log() { echo "$(date +%s.%N) $*" >>/var/log/njp.log; }
apply() {
	local flush="$${1:-}" ret snat gwo
	ret="$(cat /etc/njp/return)" snat="$(cat /etc/njp/snat)"
	iptables -t nat -F POSTROUTING
	iptables -t mangle -F PREROUTING
	ip rule del fwmark 100 table 100 2>/dev/null || true
	ip route flush table 100 2>/dev/null || true
	# Forwarded traffic only: the host's own traffic keeps its address.
	if [[ "$snat" == masq ]]; then
		iptables -t nat -A POSTROUTING -o "$out" ! -s ${edge} -j MASQUERADE
	else
		iptables -t nat -A POSTROUTING -o "$out" ! -s ${edge} -j SNAT --to-source "$snat"
	fi
	# "gwlb": replies to flows the load balancer delivered go back through it.
	gwo="$(cat /run/njp/gwo 2>/dev/null || true)"
	if [[ "$ret" == gwlb && -n "$gwo" ]]; then
		iptables -t mangle -A PREROUTING -i 'gwi-+' -j CONNMARK --set-mark 100
		iptables -t mangle -A PREROUTING -i "$out" -j CONNMARK --restore-mark
		ip route replace default dev "$gwo" table 100
		ip rule add fwmark 100 table 100
	fi
	# A mode switch starts flows afresh; the tunnel hook must not.
	if [[ "$flush" == flush ]]; then conntrack -F 2>/dev/null || true; fi
	log "apply return=$ret snat=$snat gwo=$gwo"
}
case "$1" in
apply) apply ;;
return) echo "$2" >/etc/njp/return; apply flush ;;
snat) echo "$2" >/etc/njp/snat; apply flush ;;
addip) ip addr replace "$2/32" dev "$out"; log "addip $2" ;;
delip) ip addr del "$2/32" dev "$out" 2>/dev/null || true; log "delip $2" ;;
blackhole)
	# Detached, so the command that starts it returns before the host goes dark.
	# The trap lifts it even if the unit is stopped mid-sleep, so a host
	# never stays dark.
	systemd-run --unit="njp-blackhole-$(date +%s%N)" --collect bash -ec "
		trap 'nft delete table inet njblack 2>/dev/null || true; exit' EXIT TERM INT HUP
		nft add table inet njblack
		nft add chain inet njblack in '{ type filter hook prerouting priority -500; policy drop; }'
		nft add chain inet njblack out '{ type filter hook output priority -500; policy drop; }'
		echo \"\$(date +%s.%N) blackhole on\" >>/var/log/njp.log
		sleep $2 & wait
		nft delete table inet njblack
		echo \"\$(date +%s.%N) blackhole off\" >>/var/log/njp.log"
	;;
now) date +%s.%N ;;
log) cat /var/log/njp.log ;;
*) echo "unknown: $1" >&2; exit 2 ;;
esac
EOF
chmod 0755 /usr/local/bin/njp

# gwlbtun's hook: remember the endpoint's return interface, then re-apply.
# One endpoint only: the stack has one zone. A second endpoint would
# overwrite /run/njp/gwo and its replies would go out the wrong tunnel.
cat >/usr/local/bin/njp-hook <<'EOF'
#!/bin/bash
echo "$(date +%s.%N) hook $*" >>/var/log/njp.log
if [[ "$1" == CREATE ]]; then
	echo "$3" >/run/njp/gwo
	echo 0 >"/proc/sys/net/ipv4/conf/$2/rp_filter"
else
	rm -f /run/njp/gwo
fi
/usr/local/bin/njp apply
EOF
chmod 0755 /usr/local/bin/njp-hook

cat >/etc/systemd/system/gwlbtun.service <<'EOF'
[Unit]
Description=AWS Gateway Load Balancer tunnel handler
After=network-online.target
Wants=network-online.target

[Service]
ExecStartPre=/bin/mkdir -p /run/njp
# -p 80 is the GWLB's health check. It only proves gwlbtun is running: a host
# that forwards nothing still reports healthy (seen with the rp_filter race).
ExecStart=/usr/local/bin/gwlbtun -c /usr/local/bin/njp-hook -r /usr/local/bin/njp-hook -p 80
Restart=always

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now gwlbtun
/usr/local/bin/njp apply
touch /var/lib/njp-ready
