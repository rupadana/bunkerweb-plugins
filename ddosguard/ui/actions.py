from datetime import datetime
from json import loads
from logging import getLogger
from traceback import format_exc

COUNTERS = {
    "requests": ("Requests checked", "Requests counted by DDoS Guard", "info"),
    "ips_banned": ("IPs banned", "IPs that crossed the per-IP threshold", "danger"),
    "flood_denied": ("Flood requests denied", "Requests above the per-IP threshold", "warning"),
    "attacks": ("Attacks detected", "Times attack mode started", "danger"),
    "attack_limited": ("Limited in attack mode", "Requests answered with HTTP 429", "warning"),
}
EVENT_FIELDS = ("date", "event", "ip", "requests", "server_name", "security_mode")


def _events(metrics):
    # Each worker reports its own table, under table_events or table_events_<worker>
    seen, events = set(), []
    for key, value in metrics.items():
        if key != "table_events" and not key.startswith("table_events_"):
            continue
        if isinstance(value, str):
            value = loads(value)
        for event in value if isinstance(value, list) else []:
            if event.get("id") in seen:
                continue
            seen.add(event.get("id"))
            events.append(event)
    return sorted(events, key=lambda e: e.get("date", 0), reverse=True)


def pre_render(**kwargs):
    ret = {
        f"counter_{key}": {"value": 0, "title": title, "subtitle": subtitle, "subtitle_color": color, "svg_color": color}
        for key, (title, subtitle, color) in COUNTERS.items()
    }
    ret["top_flooding_ips"] = {"col-size": "col-12 col-md-4", "data": {}, "order": {"column": 1, "dir": "desc"}, "svg_color": "danger"}
    ret["list_ddos_events"] = {"col-size": "col-12 col-md-8", "data": {}, "order": {"column": 0, "dir": "desc"}, "svg_color": "warning"}
    try:
        metrics = kwargs["bw_instances_utils"].get_metrics("ddosguard")
        for key in COUNTERS:
            ret[f"counter_{key}"]["value"] = metrics.get(f"counter_{key}", 0)
        events = _events(metrics)
        data = {field: [] for field in EVENT_FIELDS}
        top = {}
        for event in events:
            for field in EVENT_FIELDS:
                value = event.get(field) or ""
                if field == "date" and value:
                    value = datetime.fromtimestamp(value).isoformat(sep=" ")
                data[field].append(str(value))
            if event.get("ip"):
                top[event["ip"]] = top.get(event["ip"], 0) + 1
        ret["list_ddos_events"]["data"] = data
        ranked = sorted(top.items(), key=lambda item: item[1], reverse=True)
        ret["top_flooding_ips"]["data"] = {"ip": [ip for ip, _ in ranked], "bans": [count for _, count in ranked]}
    except BaseException as e:
        getLogger("UI").debug(format_exc())
        getLogger("UI").error(f"Failed to get ddosguard metrics: {e}")
        ret["error"] = str(e)
    return ret


def ddosguard(**kwargs):
    pass
