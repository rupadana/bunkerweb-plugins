from collections import Counter
from json import loads
from pathlib import Path
from time import time

# Selectable period: minutes per bar of the chart. attackmap.lua has the same table.
RANGES = {15: 1, 60: 1, 360: 10, 1440: 30, 10080: 180, 43200: 1440}
DEFAULT_RANGE = 1440
SUMMARY = Path(__file__).with_name("summary.lua").read_text()
# Without the summary in Redis, at most this many reports are counted
MAX_REPORTS = 10000
MAX_LATEST = 100
MAX_RANK = 250
FIELDS = ("id", "date", "ip", "country", "server_name", "method", "url", "status", "reason")


def _date(report):
    return float(report.get("date") or 0)


def _period(value):
    try:
        value = int(value)
    except (TypeError, ValueError):
        return DEFAULT_RANGE
    return value if value in RANGES else DEFAULT_RANGE


def _reports(bw_instances_utils, start, enough=MAX_REPORTS):
    # A small page is enough for most refreshes, everything is read only when that is not enough
    for length in (500, MAX_REPORTS):
        page = bw_instances_utils.get_reports_query(length=length, include_pane_counts=False)["data"]
        # In detect mode the request went through, so it is not a block
        reports = [report for report in page if _date(report) >= start and report.get("security_mode") != "detect"]
        if len(page) < length or _date(page[-1]) < start or len(reports) >= enough:
            break
    return reports


def _summary(period, now):
    """Counts BunkerWeb keeps in Redis, see attackmap:timer(). None without Redis or before its first run."""
    from app.routes.utils import get_redis_client

    client = get_redis_client()
    if not client:
        return None
    step = RANGES[period] * 60
    try:
        raw = client.eval(SUMMARY, 1, "{attackmap}:cursor", period, int(now // step), period * 60 // step, MAX_RANK)
    except Exception:
        return None
    return loads(raw) | {"range": period} if raw else None


def _latest(bw_instances_utils, period):
    reports = _reports(bw_instances_utils, time() - period * 60, MAX_LATEST)
    return {"range": period, "attacks": [{field: str(report.get(field, ""))[:200] for field in FIELDS} for report in reports[:MAX_LATEST]]}


def _statistics(bw_instances_utils, period):
    now = time()
    summary = _summary(period, now)
    if summary:
        return summary
    reports = _reports(bw_instances_utils, now - period * 60)
    step = RANGES[period] * 60
    bars = [0] * (period // RANGES[period])
    for report in reports:
        bars[-1 - min(len(bars) - 1, max(0, int((now - _date(report)) // step)))] += 1
    return {
        "range": period,
        "total": len(reports),
        "oldest": min(map(_date, reports), default=0),
        "bars": bars,
        "top": {field: dict(Counter(str(report.get(field, ""))[:200] for report in reports).most_common(MAX_RANK)) for field in ("country", "ip", "server_name", "reason")},
    }


def pre_render(**kwargs):
    config = kwargs["db"].get_config(global_only=True, filtered_settings=("ATTACKMAP_TARGET",))
    lat, lon = config.get("ATTACKMAP_TARGET", "-8.65,115.22").split(",")
    return _statistics(kwargs["bw_instances_utils"], DEFAULT_RANGE) | {"target": [float(lon), float(lat)]}


# Called by the page every few seconds: first the statistics, then ?part=latest for the latest blocks
def attackmap(**kwargs):
    args = kwargs.get("args", {})
    answer = _latest if args.get("part") == "latest" else _statistics
    return answer(kwargs["bw_instances_utils"], _period(args.get("range")))
