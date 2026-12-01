#!/bin/bash
set -u
SINK=192.168.0.250
TAP=tap2_0
DIR=/tmp/dcs_sink
mkdir -p "$DIR"

# 1) sink IP on the same tap as the FirmAE host side (192.168.0.2/24)
ip addr add ${SINK}/24 dev ${TAP} 2>/dev/null || true
ip link set ${TAP} up

# 2) DNS: wildcard answers all names to the sink, log every query
pkill -f "dnsmasq.*${TAP}" 2>/dev/null || true
nohup dnsmasq --no-daemon --no-resolv --no-hosts \
  --listen-address=192.168.0.2 --bind-interfaces \
  --address=/#/${SINK} --log-queries \
  --log-facility=${DIR}/dnsmasq.log >/dev/null 2>&1 &
echo $! > ${DIR}/dnsmasq.pid

# 3) HTTP sink, so observed requests get a response
pkill -f "http.server 80 --bind ${SINK}" 2>/dev/null || true
nohup python3 -m http.server 80 --bind ${SINK} --directory ${DIR} \
  > ${DIR}/http.log 2>&1 &
echo $! > ${DIR}/http.pid

# 4) capture on the guest tap
pkill -f "tcpdump -i ${TAP}" 2>/dev/null || true
nohup tcpdump -i ${TAP} -n -s 0 -w ${DIR}/dcs_spike.pcap -U \
  > ${DIR}/tcpdump.log 2>&1 &
echo $! > ${DIR}/tcpdump.pid

# 5) safety: never forward guest traffic to the real Internet
nft delete table inet spike 2>/dev/null || true
nft delete table ip spike_nat 2>/dev/null || true
nft add table inet spike
nft 'add chain inet spike forward { type filter hook forward priority -10; policy accept; }'
nft add rule inet spike forward iifname "${TAP}" counter drop
nft 'add chain inet spike input { type filter hook input priority -10; policy accept; }'

# 6) intercept DNS regardless of the guest's configured resolver
nft add table ip spike_nat
nft 'add chain ip spike_nat prerouting { type nat hook prerouting priority -100; policy accept; }'
nft add rule ip spike_nat prerouting iifname "${TAP}" udp dport 53 counter dnat to 192.168.0.2:53
nft add rule ip spike_nat prerouting iifname "${TAP}" tcp dport 53 counter dnat to 192.168.0.2:53

echo "SETUP_OK"
ip -br addr show ${TAP}
nft list ruleset | sed -n '1,80p'
