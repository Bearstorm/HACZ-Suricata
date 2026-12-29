"""Dates and times written the way the language of the page writes them."""
from datetime import datetime

MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def moment(value):
    """A local datetime from epoch seconds or an ISO 8601 text, otherwise None."""
    try:
        if type(value) in (int, float):
            return datetime.fromtimestamp(value)
        if not isinstance(value, str) or "T" not in value:
            return None
        stamp = datetime.fromisoformat(value)
        return stamp.astimezone() if stamp.tzinfo else stamp
    except (ValueError, OverflowError, OSError):
        return None


def clock(value, slovak):
    stamp = moment(value)
    if stamp is None:
        return "—"
    if slovak:
        return "%02d:%02d" % (stamp.hour, stamp.minute)
    return "%d:%02d %s" % (stamp.hour % 12 or 12, stamp.minute, "PM" if stamp.hour >= 12 else "AM")


def day_time(value, slovak, short=False):
    """29.12.2026 22:22 or Dec 29, 2026, 10:22 PM. Text that is not a date stays as it is."""
    stamp = moment(value)
    if stamp is None:
        return str(value) if value else "—"
    if slovak:
        date = "%d.%d." % (stamp.day, stamp.month) + ("" if short else str(stamp.year))
        return date + " " + clock(value, True)
    date = MONTHS[stamp.month - 1] + " " + str(stamp.day) + ("" if short else ", " + str(stamp.year))
    return date + ", " + clock(value, False)
