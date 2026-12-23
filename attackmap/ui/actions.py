# ponytail: the map works on the latest reports only, query a longer history if it must cover days
MAX_REPORTS = 500
FIELDS = ("id", "date", "ip", "country", "server_name", "method", "url", "status", "reason")


def _attacks(bw_instances_utils):
    reports = bw_instances_utils.get_reports_query(length=MAX_REPORTS, include_pane_counts=False)["data"]
    # In detect mode the request went through, so it is not a block
    return [{field: str(report.get(field, ""))[:200] for field in FIELDS} for report in reports if report.get("security_mode") != "detect"]


def pre_render(**kwargs):
    config = kwargs["db"].get_config(global_only=True, filtered_settings=("ATTACKMAP_TARGET",))
    lat, lon = config.get("ATTACKMAP_TARGET", "-8.65,115.22").split(",")
    return {"attacks": _attacks(kwargs["bw_instances_utils"]), "target": [float(lon), float(lat)]}


# Called by the page every few seconds to refresh itself
def attackmap(**kwargs):
    return {"attacks": _attacks(kwargs["bw_instances_utils"])}
