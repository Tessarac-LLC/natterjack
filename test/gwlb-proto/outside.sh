#!/bin/bash
# "outside": echoes UDP on 9000, appending the address and port it saw the
# packet come from, so the client learns which gateway carried each packet.
# Also runs iperf3 and answers ping.
set -euxo pipefail
dnf -y install iperf3

# Ports 9000-9099: new flows cycle through them, so a run never reuses a
# 5-tuple (a reused one is an existing flow to the load balancer).
cat >/usr/local/bin/echo.py <<'PY'
import selectors, socket, struct

sel = selectors.DefaultSelector()
for port in range(9000, 9100):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    s.bind(("0.0.0.0", port))
    s.setblocking(False)
    sel.register(s, selectors.EVENT_READ)
while True:
    for key, _ in sel.select():
        s = key.fileobj
        while True:
            try:
                data, (ip, port) = s.recvfrom(2048)
            except BlockingIOError:
                break
            s.sendto(data + socket.inet_aton(ip) + struct.pack("!H", port), (ip, port))
PY

cat >/etc/systemd/system/njp-echo.service <<'EOF'
[Unit]
Description=UDP echo with source address
After=network-online.target

[Service]
ExecStart=/usr/bin/python3 /usr/local/bin/echo.py
Restart=always

[Install]
WantedBy=multi-user.target
EOF

cat >/etc/systemd/system/iperf3.service <<'EOF'
[Unit]
Description=iperf3 server
After=network-online.target

[Service]
ExecStart=/usr/bin/iperf3 -s
Restart=always

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now njp-echo iperf3
touch /var/lib/njp-ready
