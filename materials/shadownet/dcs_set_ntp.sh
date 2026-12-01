#!/bin/bash
set -e
BASE=/mnt/e/dsh_talking/firmware-admission/materials/shadownet
JAR=/tmp/dcs_cookies

curl -u admin: -s -m 10 -c "$JAR" -b "$JAR" \
  'http://192.168.0.1/time.asp?token=1' -o /dev/null
curl -u admin: -s -m 10 -c "$JAR" -b "$JAR" \
  'http://192.168.0.1/time_data.asp?1' -o /tmp/dcs_td1.asp
TOKEN=$(python3 "${BASE}/dcs_token.py" /tmp/dcs_td1.asp)
echo "TOKEN_LEN=${#TOKEN}"

curl -u admin: -s -m 30 -v -c "$JAR" -b "$JAR" -X POST \
  'http://192.168.0.1/cgi/admin/wdatetime.cgi' \
  -H "TOKEN: 1@${TOKEN}" \
  -H 'Content-Type: application/x-www-form-urlencoded; charset=utf-8' \
  -H 'X-Requested-With: XMLHttpRequest' \
  -H 'Origin: http://192.168.0.1' \
  -H 'Referer: http://192.168.0.1/setup.asp?menu=setup&page=time' \
  --data 'TimeZone=UTC' \
  --data 'DayLightSaving=0' \
  --data 'Protocol=1' \
  --data-urlencode 'NTPServerIP=ntp.spike.test' \
  -w '\nHTTP:%{http_code}\n'
