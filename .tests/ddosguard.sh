#!/bin/bash
# Runs the ddosguard plugin in a real BunkerWeb: ./.tests/ddosguard.sh [version]
set -u
cd "$(dirname "$0")/.." || exit 1
BW_TAG="${1:-1.6.20}"
export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-ddosguard-tests}"
PORT="${PORT:-18080}"
NET="${NET:-10.20.30}"
URL="http://localhost:$PORT/"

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
    # The scheduler needs a plugin folder it can read, so the mounted source is copied first
    user: root
    entrypoint: ["/bin/sh", "-c", "mkdir -p /data/plugins && cp -r /ddosguard /data/plugins/ && chown -R 101:101 /data && exec su -s /bin/sh scheduler -c ./entrypoint.sh"]
    volumes: ["$PWD/ddosguard:/ddosguard:ro"]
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
      USE_MODSECURITY: "no"
      USE_LIMIT_REQ: "no"
      USE_BAD_BEHAVIOR: "no"
      WHITELIST_IP: 203.0.113.99
      USE_DDOSGUARD: "yes"
      DDOSGUARD_WINDOW: "5"
      DDOSGUARD_IP_THRESHOLD: "20"
      DDOSGUARD_BAN_TIME: "12"
      DDOSGUARD_SERVICE_THRESHOLD: "60"
      DDOSGUARD_ATTACK_IP_THRESHOLD: "5"
      DDOSGUARD_ATTACK_DURATION: "8"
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

# hit IP COUNT: status code of the last of COUNT requests
hit() {
	local code i
	for ((i = 0; i < $2; i++)); do
		code="$(curl -s -o /dev/null -w "%{http_code}" -H "Host: www.example.com" -H "X-Forwarded-For: $1" "$URL")"
	done
	echo "$code"
}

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
	[ "$(hit 203.0.113.1 1)" = 200 ] && break
	sleep 2
done
sleep 10

expect "request below the threshold passes" 200 "$(hit 203.0.113.10 20)"
expect "flooding IP is denied" 403 "$(hit 203.0.113.10 1)"
sleep 6
expect "ban outlives the counting window" 403 "$(hit 203.0.113.10 1)"
expect "other IP is not affected" 200 "$(hit 203.0.113.11 1)"
expect "whitelisted IP is never limited" 200 "$(hit 203.0.113.99 30)"
sleep 8
expect "ban expires" 200 "$(hit 203.0.113.10 1)"
expect "no attack mode: IP above the attack limit passes" 200 "$(hit 203.0.113.12 10)"
sleep 6
for i in $(seq 20 51); do hit "203.0.113.$i" 2 >/dev/null; done
expect "attack mode: normal visitor passes" 200 "$(hit 203.0.113.60 5)"
expect "attack mode: IP above the attack limit gets 429" 429 "$(hit 203.0.113.60 1)"
sleep 14
expect "attack mode ends" 200 "$(hit 203.0.113.61 10)"
sleep 5
metrics="$(compose exec -T bw-scheduler python3 -c 'import urllib.request as u; print(u.urlopen(u.Request("http://bunkerweb:5000/metrics/ddosguard", headers={"Host": "bwapi"})).read().decode())')"
for counter in requests ips_banned flood_denied attacks attack_limited; do
	expect "metric $counter is reported" yes "$(grep -q "counter_$counter\"\?: *[1-9]" <<<"$metrics" && echo yes || echo "no: $metrics")"
done
expect "flooding IP is listed" yes "$(grep -q '"ip": *"203.0.113.10"' <<<"$metrics" && echo yes || echo no)"
expect "attack start is listed" yes "$(grep -q '"event": *"attack mode started"' <<<"$metrics" && echo yes || echo no)"
echo "✅ DDoS Guard tests OK on BunkerWeb $BW_TAG"
