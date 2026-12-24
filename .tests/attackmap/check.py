# Same reports into the web UI and the public page, same statistics out: check.py CONTAINER
import json, subprocess, sys, time
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, "attackmap/ui")
import actions

now = int(time.time())
report = {"ip": "8.8.8.8", "country": "US", "server_name": "a", "method": "GET", "url": "/", "status": 403, "reason": "limit", "security_mode": "block"}
reports = [report | {"id": str(age), "date": now - age} for age in (5, 70, 1000, 5000, 30000, 100000, 700000, 3000000)]
reports.insert(1, report | {"id": "detect", "date": now - 6, "security_mode": "detect"})
actions.time = lambda: now


class Reports:
    def get_reports_query(self, length, **_):
        return {"data": reports[:length]}


def container(command, stdin):
    return subprocess.run(["docker", "exec", "-i", sys.argv[1], "sh", "-c", command], input=stdin, capture_output=True, text=True)


NGINX = """
load_module /usr/share/bunkerweb/modules/ndk_http_module.so;
load_module /usr/share/bunkerweb/modules/ngx_http_lua_module.so;
daemon off; pid /tmp/check.pid; error_log stderr; events {}
http {
  lua_package_path "/usr/share/bunkerweb/deps/lib/lua/?.lua;;"; lua_package_cpath "/usr/share/bunkerweb/deps/lib/?.so;/usr/share/bunkerweb/deps/lib/lua/?.so;;";
  init_by_lua_file /tmp/check.lua;
}
"""
# Unknown periods fall back to 24 hours
totals = {"15": 2, "60": 3, "360": 4, "1440": 5, "10080": 6, "43200": 7, "7": 5, "x": 5}
container("cat > /tmp/check.lua", Path(__file__).with_suffix(".lua").read_text())
container("cat > /tmp/reports.json", json.dumps(reports))
container("cat > /tmp/check.conf", NGINX)
run = container(f"NOW={now} PERIODS={','.join(totals)} timeout 20 nginx -c /tmp/check.conf", "")
public = [json.loads(line) for line in run.stdout.splitlines() if line.startswith("{")]
assert len(public) == len(totals), run.stderr
for (period, total), page in zip(totals.items(), public):
    ui = actions._statistics(Reports(), period)
    assert ui["total"] == sum(ui["bars"]) == total, (period, ui)
    assert ui == page, (period, ui, page)
print("yes")
