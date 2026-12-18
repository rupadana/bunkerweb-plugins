#!/bin/bash
# Runs the errorpages plugin in a real BunkerWeb: ./.tests/errorpages.sh [version]
set -u
cd "$(dirname "$0")/.." || exit 1
BW_TAG="${1:-1.6.20}"
export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-errorpages-tests}"
PORT="${PORT:-18080}"
NET="${NET:-10.20.30}"
URL="http://localhost:$PORT"

compose() {
	docker compose -f - "$@" <<EOF
services:
  bunkerweb:
    image: bunkerity/bunkerweb:$BW_TAG
    ports: ["127.0.0.1:$PORT:8080"]
    environment: &env
      API_WHITELIST_IP: "127.0.0.0/8 $NET.0/24"
    networks: [net]
  bw-scheduler:
    image: bunkerity/bunkerweb-scheduler:$BW_TAG
    depends_on: [bunkerweb]
    user: root
    entrypoint: ["/bin/sh", "-c", "mkdir -p /data/plugins && cp -r /errorpages /data/plugins/ && chown -R 101:101 /data && exec su -s /bin/sh scheduler -c ./entrypoint.sh"]
    volumes: ["$PWD/errorpages:/errorpages:ro"]
    environment:
      <<: *env
      BUNKERWEB_INSTANCES: bunkerweb
      SERVER_NAME: www.example.com
      USE_REVERSE_PROXY: "yes"
      REVERSE_PROXY_HOST: http://app
      REVERSE_PROXY_URL: /
      USE_BAD_BEHAVIOR: "no"
      USE_BUNKERNET: "no"
      USE_DNSBL: "no"
      BLACKLIST_URI: "^/forbidden"
      USE_ERRORPAGES: "yes"
      # nginx syntax on purpose: it must reach the visitor untouched and not break the config
      ERRORPAGES_403_HTML: '<html><body><h1>Custom 403</h1><p>\$\$remote_addr "quoted" {braces}; semicolon</p></body></html>'
      ERRORPAGES_502_HTML: "PGh0bWw+PGJvZHk+PGgxPkN1c3RvbSA1MDIgZnJvbSBiYXNlNjQ8L2gxPjwvYm9keT48L2h0bWw+"
    networks: [net]
  app:
    image: nginx:alpine
    networks: [net]
networks:
  net:
    ipam:
      config: [{ subnet: $NET.0/24 }]
EOF
}

get() { curl -s -H "Host: www.example.com" "$@"; }

expect() {
	if [ "$2" != "$3" ]; then
		compose logs --tail 80
		echo "❌ $1: expected $2, got $3"
		exit 1
	fi
	echo "✔️ $1 ($3)"
}

trap 'compose down -v >/dev/null 2>&1' EXIT
compose up -d || exit 1
for _ in $(seq 90); do
	[ "$(get -o /dev/null -w '%{http_code}' "$URL/")" = 200 ] && break
	sleep 2
done
sleep 10

expect "normal page passes" 200 "$(get -o /dev/null -w '%{http_code}' "$URL/")"
expect "custom 403 keeps its status" 403 "$(get -o /dev/null -w '%{http_code}' "$URL/forbidden")"
body="$(get "$URL/forbidden")"
expect "custom 403 page is served" yes "$(grep -q 'Custom 403' <<<"$body" && echo yes || echo "no: $body")"
expect "nginx syntax in the HTML arrives untouched" yes "$(grep -qF '$remote_addr "quoted" {braces}; semicolon' <<<"$body" && echo yes || echo "no: $body")"
expect "scripts are blocked by CSP" yes "$(get -D - -o /dev/null "$URL/forbidden" | grep -qi "content-security-policy: default-src 'none'" && echo yes || echo no)"
body="$(get -X PUT "$URL/")"
expect "code without a custom page keeps the default page" yes "$(grep -q 'Method Not Allowed' <<<"$body" && ! grep -q Custom <<<"$body" && echo yes || echo "no: $body")"
compose stop app >/dev/null 2>&1
expect "custom 502 keeps its status" 502 "$(get -o /dev/null -w '%{http_code}' "$URL/")"
expect "base64 page is decoded" yes "$(get "$URL/" | grep -q 'Custom 502 from base64' && echo yes || echo no)"
echo "✅ Error Pages tests OK on BunkerWeb $BW_TAG"
