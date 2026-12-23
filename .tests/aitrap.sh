#!/bin/bash
# Runs the aitrap plugin in a real BunkerWeb: ./.tests/aitrap.sh [version]
set -u
cd "$(dirname "$0")/.." || exit 1
BW_TAG="${1:-1.6.20}"
export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-aitrap-tests}"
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
    entrypoint: ["/bin/sh", "-c", "mkdir -p /data/plugins && cp -r /aitrap /data/plugins/ && chown -R 101:101 /data && exec su -s /bin/sh scheduler -c ./entrypoint.sh"]
    volumes: ["$PWD/aitrap:/aitrap:ro", "bw-lib:/var/lib/bunkerweb"]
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
      USE_LIMIT_REQ: "no"
      USE_BAD_BEHAVIOR: "no"
      USE_AITRAP: "yes"
      AITRAP_LEVELS: "3"
      AITRAP_BAN_TIME: "8"
      USE_ANTIDDOS: "yes"
      ANTIDDOS_WINDOW: "5"
      ANTIDDOS_IP_THRESHOLD: "20"
      ANTIDDOS_BAN_TIME: "8"
      ANTIDDOS_SERVICE_THRESHOLD: "60"
      ANTIDDOS_ATTACK_IP_THRESHOLD: "5"
      ANTIDDOS_ATTACK_DURATION: "8"
    networks: [net]
  bw-ui:
    image: bunkerity/bunkerweb-ui:$BW_TAG
    ports: ["127.0.0.1:$((PORT - 1080)):7000"]
    volumes: ["bw-lib:/var/lib/bunkerweb"]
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

[ -z "${DEMO:-}" ] && trap 'compose down -v >/dev/null 2>&1' EXIT
compose up -d || exit 1
for _ in $(seq 90); do
	[ "$(hit 203.0.113.1 1)" = 200 ] && break
	sleep 2
done
sleep 10
if [ -n "${DEMO:-}" ]; then
	echo "Demo running on http://localhost:$PORT, UI on http://localhost:$((PORT - 1080)) (stop it with: COMPOSE_PROJECT_NAME=$COMPOSE_PROJECT_NAME docker compose down -v)"
	exit 0
fi

get() { curl -s -H "Host: www.example.com" -H "X-Forwarded-For: $1" "${@:3}" "http://localhost:$PORT$2"; }

expect "normal page passes" 200 "$(hit 203.0.113.10 1)"
# Answers the question on a game page, like a bot with a calculator would
solve() {
	python3 -I -c '
import re, sys
page = sys.stdin.read()
if m := re.search(r"Compute: (\d+) \* (\d+)", page):
    print(int(m[1]) * int(m[2]))
elif m := re.search(r"Compute: (\d+) \^ (\d+) mod (\d+)", page):
    print(pow(int(m[1]), int(m[2]), int(m[3])))
elif m := re.search(r"letter \"(\w)\" appears in: (\w+)", page):
    print(m[2].count(m[1]))
'
}
level() { grep -o 'Level [0-9]* of [0-9]*' <<<"$1"; }

page="$(get 203.0.113.10 /.env)"
expect "bait path shows level 1" "Level 1 of 3" "$(level "$page")"
page="$(get 203.0.113.10 "/.env?answer=$(solve <<<"$page")")"
expect "right answer goes to level 2" "Level 2 of 3" "$(level "$page")"
page="$(get 203.0.113.10 /.env?answer=-1)"
expect "wrong answer resets to level 1" "Level 1 of 3" "$(level "$page")"
expect "ModSecurity is on: the same attack on a normal page is blocked" 403 "$(get 203.0.113.32 '/?id=1%27%20OR%201=1--' -o /dev/null -w '%{http_code}')"
expect "bait path still shows the game to a scanner user agent" "Level 1 of 3" "$(level "$(get 203.0.113.30 /.env -A 'Nikto/2.5.0')")"
expect "bait path still shows the game to a request ModSecurity scores as an attack" "Level 1 of 3" "$(level "$(get 203.0.113.31 '/.env?id=1%27%20OR%201=1--')")"
expect "level cannot be chosen by the client" "Level 1 of 3" "$(level "$(get 203.0.113.10 '/.env?level=3')")"
for _ in 1 2 3; do
	page="$(get 203.0.113.10 "/.env?answer=$(solve <<<"$page")")"
done
token="$(grep -o 'sk_live_[0-9a-f]*' <<<"$page" | head -1)"
expect "3 levels reveal a fake token" 40 "$((${#token}))"
expect "unknown token is ignored" 200 "$(get 203.0.113.20 / -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer sk_live_'"$(printf '0%.0s' {1..32})")"
expect "fake token use is denied" 403 "$(get 203.0.113.20 / -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $token")"
expect "token user is banned" 403 "$(hit 203.0.113.20 1)"
expect "other IP not affected" 200 "$(hit 203.0.113.21 1)"
sleep 5
metrics="$(compose exec -T bw-scheduler python3 -c 'import urllib.request as u; print(u.urlopen(u.Request("http://bunkerweb:5000/metrics/aitrap", headers={"Host": "bwapi"})).read().decode())')"
expect "token events are reported" 2 "$(grep -o '"event": *"token \(given\|used\)"' <<<"$metrics" | wc -l | tr -d ' ')"
expect "token use names the IP it was given to" 1 "$(grep -o '"given_to": *"203.0.113.10"' <<<"$metrics" | wc -l | tr -d ' ')"
for counter in bait_visits levels_solved wrong_answers tokens_given tokens_used; do
	expect "metric $counter is reported" yes "$(grep -q "counter_$counter\"\?: *[1-9]" <<<"$metrics" && echo yes || echo "no: $metrics")"
done
echo "✅ AI Trap tests OK on BunkerWeb $BW_TAG"
