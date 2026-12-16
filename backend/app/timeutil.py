"""UTC time helpers. All stored timestamps are ISO-8601 UTC with microseconds."""
import re
from datetime import datetime, timedelta, timezone

UTC = timezone.utc
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_FRAC = re.compile(r"\.(\d+)")


def parse_ts(value) -> datetime:
    if isinstance(value, datetime):
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    if isinstance(value, str) and re.fullmatch(r"\d+(\.\d+)?", value.strip()):
        value = float(value) if "." in value else int(value)
    if isinstance(value, (int, float)):
        n = int(value) if isinstance(value, int) else int(round(value * 1_000_000))
        if isinstance(value, float):  # seconds as float
            return _EPOCH + timedelta(microseconds=n)
        if n >= 10**17:
            us = n // 1000
        elif n >= 10**14:
            us = n
        elif n >= 10**11:
            us = n * 1000
        else:
            us = n * 1_000_000
        return _EPOCH + timedelta(microseconds=us)
    s = str(value).strip()
    if s[-1:] in ("Z", "z"):
        s = s[:-1] + "+00:00"
    s = _FRAC.sub(lambda m: "." + (m.group(1) + "000000")[:6], s, count=1)
    dt = datetime.fromisoformat(s)
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def iso(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def now_iso() -> str:
    return iso(datetime.now(UTC))


def norm_iso(value):
    """Normalise to our ISO format; returns None for empty / Docker 'zero' times."""
    if value in (None, "", 0):
        return None
    if isinstance(value, str) and value.startswith("0001-01-01"):
        return None
    return iso(parse_ts(value))
