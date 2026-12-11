#!/bin/bash
set -e
BASE=/mnt/e/dsh_talking/firmware-admission/materials/shadownet
JAR=/tmp/dcs_cookies
HOST=${DCS_HOST:-192.168.0.20}
NTP_SERVER=${NTP_SERVER:-ntp.spike.test}

curl -u admin: -s -m 10 -c "$JAR" -b "$JAR" \
  "http://${HOST}/time.asp?token=1" -o /dev/null
curl -u admin: -s -m 10 -c "$JAR" -b "$JAR" \
  "http://${HOST}/time_data.asp?1" -o /tmp/dcs_td1.asp
TOKEN=$(python3 "${BASE}/dcs_token.py" /tmp/dcs_td1.asp)
echo "TOKEN_LEN=${#TOKEN}"

curl -u admin: -s -m 15 -v -c "$JAR" -b "$JAR" -X POST \
  "http://${HOST}/cgi/admin/wdatetime.cgi" \
  -H "TOKEN: 1@${TOKEN}" \
  -H 'Content-Type: application/x-www-form-urlencoded; charset=utf-8' \
  -H 'X-Requested-With: XMLHttpRequest' \
  -H "Origin: http://${HOST}" \
  -H "Referer: http://${HOST}/setup.asp?menu=setup&page=time" \
  --data 'TimeZone=UTC' \
  --data 'DayLightSaving=0' \
  --data 'Protocol=1' \
  --data-urlencode "NTPServerIP=${NTP_SERVER}" \
  -w '\nHTTP:%{http_code}\n'
