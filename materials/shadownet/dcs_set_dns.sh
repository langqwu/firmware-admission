#!/bin/bash
set -e
BASE=/mnt/e/dsh_talking/firmware-admission/materials/shadownet
JAR=/tmp/dcs_cookies
HOST=${DCS_HOST:-192.168.0.1}
NEW_IP=${DCS_NEW_IP:-192.168.0.20}

curl -u admin: -s -m 10 -c "$JAR" -b "$JAR" \
  "http://${HOST}/network.asp?token=1" -o /dev/null
curl -u admin: -s -m 10 -c "$JAR" -b "$JAR" \
  "http://${HOST}/network_data.asp?1" -o /tmp/dcs_network_data.asp
TOKEN=$(python3 "${BASE}/dcs_token.py" /tmp/dcs_network_data.asp)
echo "TOKEN_LEN=${#TOKEN}"

curl -u admin: -s -m 30 -v -c "$JAR" -b "$JAR" -X POST \
  "http://${HOST}/cgi/admin/network.cgi" \
  -H "TOKEN: 1@${TOKEN}" \
  -H 'Content-Type: application/x-www-form-urlencoded; charset=utf-8' \
  -H 'X-Requested-With: XMLHttpRequest' \
  -H "Origin: http://${HOST}" \
  -H "Referer: http://${HOST}/setup.asp?menu=setup&page=network" \
  --data 'BootProto=0' \
  --data "IP=${NEW_IP}" \
  --data 'SubnetMask=255.255.255.0' \
  --data 'Gateway=192.168.0.2' \
  --data 'DNS0=192.168.0.2' \
  --data 'DNS1=' \
  --data 'HTTPPort=80' \
  --data 'RTSPPort=554' \
  --data 'HTTPSEnable=1' \
  --data 'HTTPSPort=443' \
  --data 'UPnPEnable=1' \
  --data 'UPnPPortForwardEnable=0' \
  --data 'BonjourEnable=1' \
  --data 'BonjourName=' \
  --data 'HTTPAuthenticate=1' \
  --data 'RTSPAuthenticate=2' \
  -w '\nHTTP:%{http_code}\n'
