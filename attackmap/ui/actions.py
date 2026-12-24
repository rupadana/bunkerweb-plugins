from collections import Counter
from time import time

# Selectable period: minutes per bar of the chart. attackmap.lua has the same table.
RANGES = {15: 1, 60: 1, 360: 10, 1440: 30, 10080: 180, 43200: 1440}
DEFAULT_RANGE = 1440
# ponytail: counts at most 10000 blocks (what Redis keeps by default), a bigger history needs counting in Redis
MAX_REPORTS = 10000
MAX_LATEST = 100
MAX_RANK = 250
FIELDS = ("id", "date", "ip", "country", "server_name", "method", "url", "status", "reason")


def _date(report):
    return float(report.get("date") or 0)


def _statistics(bw_instances_utils, period):
    try:
        period = int(period)
    except (TypeError, ValueError):
        period = DEFAULT_RANGE
    if period not in RANGES:
        period = DEFAULT_RANGE
    now = time()
    start = now - period * 60
    # A small page is enough for most refreshes, everything is read only when the period goes further back
    for length in (500, MAX_REPORTS):
        reports = bw_instances_utils.get_reports_query(length=length, include_pane_counts=False)["data"]
        if len(reports) < length or _date(reports[-1]) < start:
            break
    # In detect mode the request went through, so it is not a block
    reports = [report for report in reports if _date(report) >= start and report.get("security_mode") != "detect"]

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
        "attacks": [{field: str(report.get(field, ""))[:200] for field in FIELDS} for report in reports[:MAX_LATEST]],
    }


def pre_render(**kwargs):
    config = kwargs["db"].get_config(global_only=True, filtered_settings=("ATTACKMAP_TARGET",))
    lat, lon = config.get("ATTACKMAP_TARGET", "-8.65,115.22").split(",")
    return _statistics(kwargs["bw_instances_utils"], DEFAULT_RANGE) | {"target": [float(lon), float(lat)]}


# Called by the page every few seconds to refresh itself
def attackmap(**kwargs):
    return _statistics(kwargs["bw_instances_utils"], kwargs.get("args", {}).get("range"))
