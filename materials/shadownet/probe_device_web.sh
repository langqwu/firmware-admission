#!/usr/bin/env bash
# 通用 Web/端口/被动流量探针；只读访问隔离影子设备。
# 用法：sudo bash probe_device_web.sh <guest-ip> <tap> <out-dir>
set -u

IP="${1:?guest ip required}"
TAP="${2:?tap required}"
OUT="${3:?output dir required}"
mkdir -p "$OUT"

curl_headers() {
  local name="$1"
  local path="$2"
  curl -sS -D "$OUT/${name}.headers" -o "$OUT/${name}.body" \
    -m 5 "http://$IP$path" 2>"$OUT/${name}.error" || true
}

curl_headers root /
curl_headers login /login
curl_headers wizard /wizard/index-wizard.html
curl_headers hnap /HNAP1/
curl_headers cgi /cgi-bin/
curl_headers goform /goform/

{
  echo -e "path\tstatus\tlocation\tbytes\tsha256"
  for path in / /login /wizard/index-wizard.html /HNAP1/ /cgi-bin/ /goform/ /setup.cgi /apply.cgi; do
    file=$(mktemp)
    headers=$(mktemp)
    status=$(curl -sS -D "$headers" -o "$file" -m 5 -w '%{http_code}' \
      "http://$IP$path" 2>/dev/null || echo 000)
    location=$(awk 'BEGIN{IGNORECASE=1} /^Location:/{sub(/\r$/,""); print $2}' "$headers")
    bytes=$(wc -c < "$file")
    digest=$(sha256sum "$file" | cut -d' ' -f1)
    printf "%s\t%s\t%s\t%s\t%s\n" "$path" "$status" "$location" "$bytes" "$digest"
    rm -f "$file" "$headers"
  done
} > "$OUT/http_endpoints.tsv"

for port in 21 22 23 53 80 443 8080 8443 9000 9999; do
  if timeout 1 bash -c "</dev/tcp/$IP/$port" >/dev/null 2>&1; then
    echo "$port open"
  else
    echo "$port closed"
  fi
done > "$OUT/ports.txt"

for name in root login wizard; do
  curl -sS -L -D "$OUT/${name}_follow.headers" -o "$OUT/${name}_follow.body" \
    -m 5 "http://$IP/$(case "$name" in root) echo '';; login) echo login;; wizard) echo wizard/index-wizard.html;; esac)" \
    2>"$OUT/${name}_follow.error" || true
done

timeout 25 tcpdump -i "$TAP" -nn -vv > "$OUT/tcpdump_25s.txt" 2>&1 || true

{
  echo "# Web/端口/被动流量探针"
  echo
  echo "- guest: $IP"
  echo "- tap: $TAP"
  echo "- generated: $(date -Is)"
  echo
  echo "## HTTP 端点"
  cat "$OUT/http_endpoints.tsv"
  echo
  echo "## 端口"
  cat "$OUT/ports.txt"
  echo
  echo "## 25 秒被动流量"
  grep -E 'packets captured|IP6? ' "$OUT/tcpdump_25s.txt" | head -50
} > "$OUT/summary.md"
