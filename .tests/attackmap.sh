#!/bin/bash
# Runs the attackmap plugin in a real BunkerWeb with its web UI: ./.tests/attackmap.sh [version]
# USE_REDIS=no tests without Redis.
# DEMO=1 ADMIN_PASSWORD=... leaves it running, sign in as "admin".
set -u
cd "$(dirname "$0")/.." || exit 1
BW_TAG="${1:-1.6.20}"
export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-attackmap-tests}"
PORT="${PORT:-18080}"
UI="http://localhost:$((PORT - 1080))"
NET="${NET:-10.20.30}"
USE_REDIS="${USE_REDIS:-yes}"
ADMIN_PASSWORD="${ADMIN_PASSWORD:-Aa1!$(openssl rand -hex 12)}"
MAP_PASSWORD="${MAP_PASSWORD:-$(openssl rand -hex 12)}"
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
      MULTISITE: "yes"
      SERVER_NAME: www.example.com map.example.com
      USE_REVERSE_PROXY: "yes"
      REVERSE_PROXY_HOST: http://app
      REVERSE_PROXY_URL: /
      USE_REAL_IP: "yes"
      REAL_IP_FROM: 0.0.0.0/0
      USE_BUNKERNET: "no"
      USE_BLACKLIST: "no"
      USE_DNSBL: "no"
      USE_LIMIT_REQ: "no"
      SEND_ANONYMOUS_REPORT: "no"
      USE_ATTACKMAP: "yes"
      USE_REDIS: "$USE_REDIS"
      REDIS_HOST: bw-redis
      METRICS_MAX_BLOCKED_REQUESTS_REDIS: 100k
      ATTACKMAP_TARGET: "-8.65,115.22"
      WHITELIST_IP: 203.0.113.99
      # On the root of a service that also has a reverse proxy there
      map.example.com_ATTACKMAP_PUBLIC: "yes"
      map.example.com_ATTACKMAP_PATH: /
      map.example.com_ATTACKMAP_USER: noc
      map.example.com_ATTACKMAP_PASSWORD: "$MAP_PASSWORD"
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
  bw-redis:
    image: redis:7-alpine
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
# map PATH [curl options]: request to the public map
map() { curl -s -H "Host: map.example.com" "${@:2}" "http://localhost:$PORT$1"; }
code() { map "$@" -o /dev/null -w '%{http_code}'; }
ui() { curl -s -b "$JAR" -c "$JAR" "$@"; }
token() { grep -o 'name="csrf_token"[^>]*value="[^"]*"' | head -1 | sed 's/.*value="//; s/"$//'; }
total() { python3 -c 'import json, sys; d = json.load(sys.stdin)["data"]; print(d["range"], d["total"], sorted(d["top"]["ip"].items()))'; }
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

expect "every period counts the same on both pages" yes "$(python3 .tests/attackmap/check.py "$(compose ps -q bunkerweb)" 2>&1)"
expect "attack from the US is blocked" 403 "$(attack 8.8.4.4)"
expect "attack from Russia is blocked" 403 "$(attack 77.88.8.8 '/?q=</script><script>alert(1)</script>')"
sleep 7
csrf="$(ui "$UI/login" | token)"
expect "sign in works" 302 "$(ui -o /dev/null -w '%{http_code}' --data-urlencode "csrf_token=$csrf" --data-urlencode username=admin --data-urlencode "password=$ADMIN_PASSWORD" "$UI/login")"
page="$(ui "$UI/plugins/attackmap")"
expect "map page is served" yes "$(has '<div id="attackmap">' "$page")"
expect "page counts blocks per country" yes "$(has '"RU": 1' "$page")"
expect "server location comes from the setting" yes "$(has '"target": [115.22, -8.65]' "$page")"
expect "page loads without the list of attacks" no "$(has 'alert(1)' "$page")"
csrf="$(grep -o 'const CSRF = "[^"]*"' <<<"$page" | cut -d'"' -f2)"
expect "attack from China is blocked" 403 "$(attack 114.114.114.114)"
sleep 7
live="$(ui -X POST -H "X-CSRFToken: $csrf" -H 'Content-Type: application/json' -d '{}' "$UI/plugins/attackmap?range=15&part=latest")"
expect "live refresh returns the new block" yes "$(has '114.114.114.114' "$live")"
expect "live refresh uses the chosen period" 15 "$(python3 -c 'import json, sys; print(json.load(sys.stdin)["data"]["range"])' <<<"$live")"
good="noc:$MAP_PASSWORD"
for path in / /attackmap-assets/data /attackmap-assets/latest /attackmap-assets/topojson.js /attackmap-assets/world.json; do
	expect "public $path needs a login" 401 "$(code "$path")"
	expect "public $path opens with the right login" 200 "$(code "$path" -u "$good")"
done
expect "public map asks the browser for a login" yes "$(has 'WWW-Authenticate: Basic' "$(map / -D - -o /dev/null)")"
expect "wrong password is refused" 401 "$(code / -u noc:wrong-password -H 'X-Forwarded-For: 203.0.113.50')"
expect "empty login is refused" 401 "$(code / -u : -H 'X-Forwarded-For: 203.0.113.51')"
expect "whitelisted IP still needs a login" 401 "$(code /attackmap-assets/data -H 'X-Forwarded-For: 203.0.113.99')"
expect "refused answer holds no attack data" no "$(has 77.88.8.8 "$(map / )$(map /attackmap-assets/latest)")"
page="$(map / -u "$good")"
expect "public page counts blocks per country" yes "$(has '"RU":1' "$page")"
expect "public page is fully rendered" no "$(has '{{' "$page")"
expect "public page loads without the list of attacks" no "$(has 'alert(1)' "$page")"
expect "public list is valid JSON with the attacks" yes "$(map /attackmap-assets/latest -u "$good" | python3 -c 'import json, sys; print("yes" if any(a["ip"] == "114.114.114.114" for a in json.load(sys.stdin)["data"]["attacks"]) else "no")')"
expect "public data uses the chosen period" 60 "$(map '/attackmap-assets/data?range=60' -u "$good" | python3 -c 'import json, sys; print(json.load(sys.stdin)["data"]["range"])')"
expect "other services do not serve the map" no "$(has attackmap "$(curl -s -u "$good" -H 'Host: www.example.com' "http://localhost:$PORT/attackmap-assets/data")")"
if [ "$USE_REDIS" = yes ]; then
	compose restart bunkerweb >/dev/null 2>&1
	for _ in $(seq 60); do [ "$(code / -u "$good")" = 200 ] && break; sleep 1; done
	expect "public map keeps its history after a restart" yes "$(has 77.88.8.8 "$(map /attackmap-assets/latest -u "$good")")"
	expect "all reports in Redis are counted once" yes "$(python3 .tests/attackmap/redis.py "$(compose ps -q bw-redis)" "http://localhost:$PORT" "$good" 2>&1)"
	expect "web UI counts the same" "$(map '/attackmap-assets/data?range=43200' -u "$good" | total)" "$(ui -X POST -H "X-CSRFToken: $csrf" -H 'Content-Type: application/json' -d '{}' "$UI/plugins/attackmap?range=43200" | total)"
fi
expect "UI page needs a login" 302 "$(curl -s -o /dev/null -w '%{http_code}' "$UI/plugins/attackmap")"
echo "✅ Attack Map tests OK on BunkerWeb $BW_TAG"
