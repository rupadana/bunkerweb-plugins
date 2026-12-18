from datetime import datetime
from json import loads
from logging import getLogger
from traceback import format_exc

COUNTERS = {
    "bait_visits": ("Bait visits", "Clients that opened a bait path", "warning"),
    "levels_solved": ("Levels solved", "Puzzles answered correctly", "info"),
    "wrong_answers": ("Wrong answers", "Puzzles answered wrongly", "secondary"),
    "tokens_given": ("Fake tokens given", "Clients that finished the game", "primary"),
    "tokens_used": ("Fake tokens used", "Requests denied and banned", "danger"),
}
EVENT_FIELDS = ("date", "event", "ip", "given_to", "token", "server_name")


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
    ret["list_aitrap_tokens"] = {"col-size": "col-12", "data": {}, "order": {"column": 0, "dir": "desc"}, "svg_color": "danger"}
    try:
        metrics = kwargs["bw_instances_utils"].get_metrics("aitrap")
        for key in COUNTERS:
            ret[f"counter_{key}"]["value"] = metrics.get(f"counter_{key}", 0)
        data = {field: [] for field in EVENT_FIELDS}
        for event in _events(metrics):
            for field in EVENT_FIELDS:
                value = event.get(field) or ""
                if field == "date" and value:
                    value = datetime.fromtimestamp(value).isoformat(sep=" ")
                data[field].append(str(value))
        ret["list_aitrap_tokens"]["data"] = data
    except BaseException as e:
        getLogger("UI").debug(format_exc())
        getLogger("UI").error(f"Failed to get aitrap metrics: {e}")
        ret["error"] = str(e)
    return ret


def aitrap(**kwargs):
    pass
