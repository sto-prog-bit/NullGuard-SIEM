def get_field(obj, *names):
    if not isinstance(obj, dict):
        return None

    fields = {
        str(k).lower(): v for k, v in obj.items()
    }

    for name in names:
        value = fields.get(name.lower())
        if value is not None:
            value = str(value).strip()
            if value and value not in ("-", "None", "NULL"):
                return value
    return None


def extract_context(event):
    data = event.get("data") or {}
    if not isinstance(data, dict):
        data = {}

    win = data.get("win") or {}
    if not isinstance(win, dict):
        win = {}

    details = win.get("eventdata") or {}
    if not isinstance(details, dict):
        details = {}

    # Windows eventdata may contain named entries in data[]
    nested = details.get("data")
    if isinstance(nested, list):
        details = details.copy()
        for item in nested:
            if isinstance(item, dict) and item.get("name"):
                details.setdefault(
                    item["name"],
                    item.get("value", item.get("#text"))
                )

    actor = (
        get_field(details, "subjectUserName", "user")
        or get_field(data, "srcuser")
    )

    target = (
        get_field(details, "targetUserName")
        or get_field(data, "dstuser")
    )

    rule_id = str((event.get("rule") or {}).get("id", ""))

    # UID semantics validated for these Linux events
    actor_uid = None
    if rule_id == "5501" or get_field(data, "srcuser"):
        actor_uid = get_field(data, "uid")

    return actor, target, actor_uid
