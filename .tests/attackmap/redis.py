# Fills Redis with more than 10000 reports and checks what the public page counts: redis.py CONTAINER URL USER:PASSWORD
import base64, json, subprocess, sys, time, urllib.request
from collections import Counter

container, url, login = sys.argv[1:]
STEPS = {15: 1, 60: 1, 360: 10, 1440: 30, 10080: 180, 43200: 1440}


def redis(*command, stdin=""):
    run = subprocess.run(["docker", "exec", "-i", container, "redis-cli", *command], input=stdin, capture_output=True, text=True, check=True)
    return run.stdout.strip()


def page(period, part="data"):
    request = urllib.request.Request(f"{url}/attackmap-assets/{part}?range={period}", headers={"Host": "map.example.com", "Authorization": "Basic " + base64.b64encode(login.encode()).decode()})
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.load(response)["data"]


def compare(name, reports):
    for _ in range(20):
        time.sleep(2)
        wrong = []
        for period, minutes in STEPS.items():
            step, now = minutes * 60, time.time()
            first = now // step - period // minutes + 1
            counted = [report for report in reports if report["security_mode"] != "detect" and report["date"] // step >= first]
            data = page(period)
            got = (data["total"], sum(data["bars"]), data["top"]["country"], data["top"]["ip"])
            want = (len(counted), len(counted), dict(Counter(r["country"] for r in counted)), dict(Counter(r["ip"] for r in counted)))
            if got != want:
                wrong.append((period, got[:3], want[:3]))
            # The limit of 2 requests per second stays on
            time.sleep(0.6)
        if not wrong:
            return
    sys.exit(f"{name}: {wrong}")


now = time.time()
reports = [json.loads(line) for line in redis("LRANGE", "requests", "0", "-1").splitlines()]
ages = [i * 215 for i in range(12000)]
new = [
    {"id": f"seed{i}", "date": now - age, "ip": f"8.8.{i % 7}.{i % 11}", "country": ("US", "CN", "RU")[i % 3], "server_name": "a", "method": "GET", "url": "/", "status": 403, "reason": "limit", "security_mode": "detect" if i % 5 == 0 else "block"}
    for i, age in reversed(list(enumerate(ages)))
]
redis(stdin="".join("RPUSH requests '" + json.dumps(report) + "'\n" for report in new))
reports += new
compare("new reports", reports)
# The latest blocks are the last ones in the list, without those of detect mode (seed0)
assert [attack["id"] for attack in page(43200, "latest")["attacks"][:3]] == ["seed1", "seed2", "seed3"]
redis("DEL", "{attackmap}:cursor")
compare("first run on an existing history", reports)
redis("DEL", "requests")
time.sleep(12)
compare("list lost by Redis", reports)
print("yes")
