#!/bin/bash
# Runs the attackmap plugin in a real BunkerWeb with its web UI: ./.tests/attackmap.sh [version]
# DEMO=1 ADMIN_PASSWORD=... leaves it running, sign in as "admin".
set -u
cd "$(dirname "$0")/.." || exit 1
BW_TAG="${1:-1.6.20}"
export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-attackmap-tests}"
PORT="${PORT:-18080}"
UI="http://localhost:$((PORT - 1080))"
NET="${NET:-10.20.30}"
ADMIN_PASSWORD="${ADMIN_PASSWORD:-Aa1!$(openssl rand -hex 12)}"
JAR="$(mktemp)"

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
    entrypoint: ["/bin/sh", "-c", "mkdir -p /data/plugins && cp -r /attackmap /data/plugins/ && chown -R 101:101 /data && exec su -s /bin/sh scheduler -c ./entrypoint.sh"]
    volumes: ["$PWD/attackmap:/attackmap:ro", "bw-lib:/var/lib/bunkerweb"]
    environment:
      <<: *env
      BUNKERWEB_INSTANCES: bunkerweb
      SERVER_NAME: www.example.com
      USE_REVERSE_PROXY: "yes"
      REVERSE_PROXY_HOST: http://app
      REVERSE_PROXY_URL: /
      USE_REAL_IP: "yes"
      REAL_IP_FROM: 0.0.0.0/0
      USE_BUNKERNET: "no"
      USE_BLACKLIST: "no"
      USE_DNSBL: "no"
      SEND_ANONYMOUS_REPORT: "no"
      USE_ATTACKMAP: "yes"
      ATTACKMAP_TARGET: "-8.65,115.22"
    networks: [net]
  bw-ui:
    image: bunkerity/bunkerweb-ui:$BW_TAG
    depends_on: [bw-scheduler]
    ports: ["127.0.0.1:$((PORT - 1080)):7000"]
    volumes: ["bw-lib:/var/lib/bunkerweb"]
    environment:
      ADMIN_USERNAME: admin
      ADMIN_PASSWORD: "$ADMIN_PASSWORD"
    networks: [net]
  app:
    image: nginx:alpine
    networks: [net]
volumes:
  bw-lib:
networks:
  net:
    ipam:
      config: [{ subnet: $NET.0/24 }]
EOF
}

# attack IP [URL]: status code of a request ModSecurity blocks
attack() { curl -s -o /dev/null -w '%{http_code}' -H "Host: www.example.com" -H "X-Forwarded-For: $1" "http://localhost:$PORT${2:-/?id=1%27%20OR%201=1--}"; }
ui() { curl -s -b "$JAR" -c "$JAR" "$@"; }
token() { grep -o 'name="csrf_token"[^>]*value="[^"]*"' | head -1 | sed 's/.*value="//; s/"$//'; }
has() { grep -qF -- "$1" <<<"$2" && echo yes || echo no; }

expect() {
	if [ "$2" != "$3" ]; then
		compose logs --tail 60
		echo "❌ $1: expected $2, got $3"
		exit 1
	fi
	echo "✔️ $1 ($3)"
}

[ -z "${DEMO:-}" ] && trap 'compose down -v >/dev/null 2>&1; rm -f "$JAR"' EXIT
compose up -d || exit 1
# Countries are known once the scheduler has downloaded the GeoIP database
for _ in $(seq 150); do
	[ "$(attack 8.8.8.8)" = 403 ] && compose exec -T bunkerweb test -s /var/cache/bunkerweb/jobs/country.mmdb && ui -o /dev/null "$UI/login" && break
	sleep 2
done
sleep 12
[ -n "${DEMO:-}" ] && { echo "Site: http://localhost:$PORT, UI: $UI/plugins/attackmap"; exit 0; }

expect "attack from the US is blocked" 403 "$(attack 8.8.4.4)"
expect "attack from Russia is blocked" 403 "$(attack 77.88.8.8 '/?q=</script><script>alert(1)</script>')"
sleep 7
csrf="$(ui "$UI/login" | token)"
expect "sign in works" 302 "$(ui -o /dev/null -w '%{http_code}' --data-urlencode "csrf_token=$csrf" --data-urlencode username=admin --data-urlencode "password=$ADMIN_PASSWORD" "$UI/login")"
page="$(ui "$UI/plugins/attackmap")"
expect "map page is served" yes "$(has '<div id="attackmap">' "$page")"
expect "blocks carry their country" yes "$(has '"country": "RU"' "$page")"
expect "server location comes from the setting" yes "$(has '"target": [115.22, -8.65]' "$page")"
expect "attack URL cannot inject a script" no "$(has '<script>alert(1)' "$page")"
csrf="$(grep -o 'const CSRF = "[^"]*"' <<<"$page" | cut -d'"' -f2)"
expect "attack from China is blocked" 403 "$(attack 114.114.114.114)"
sleep 7
live="$(ui -X POST -H "X-CSRFToken: $csrf" -H 'Content-Type: application/json' -d '{}' "$UI/plugins/attackmap")"
expect "live refresh returns the new block" yes "$(has '114.114.114.114' "$live")"
expect "page needs a login" 302 "$(curl -s -o /dev/null -w '%{http_code}' "$UI/plugins/attackmap")"
echo "✅ Attack Map tests OK on BunkerWeb $BW_TAG"
