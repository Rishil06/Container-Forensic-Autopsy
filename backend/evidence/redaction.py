"""Secret redaction. Applied BEFORE hashing and storage so secrets never reach the evidence store."""
import re

REDACTED = "[REDACTED]"
SENSITIVE_KEY = re.compile(
    r"(pass(word|wd)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credential|auth(orization)?)",
    re.I,
)
_VALUE_PATTERNS = [
    (re.compile(r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|apikey)(\s*[=:]\s*)(\S+)"), r"\1\2" + REDACTED),
    (re.compile(r"(?i)(--?(?:password|passwd|token|secret|api-key)[ =])(\S+)"), r"\1" + REDACTED),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*"), r"\1" + REDACTED),
    (re.compile(r"(?i)(authorization:\s*\w+\s+)\S+"), r"\1" + REDACTED),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED_AWS_KEY_ID]"),
    (re.compile(r"(?i)(https?://[^/\s:@]+:)([^@\s/]+)(@)"), r"\1" + REDACTED + r"\3"),
]


def redact_text(text):
    if not isinstance(text, str):
        return text
    for pattern, repl in _VALUE_PATTERNS:
        text = pattern.sub(repl, text)
    return text


def redact_env(env):
    """Accepts ['K=V', ...] or {K: V}. Returns {K: V-or-[REDACTED]}. Values of sensitive keys are never kept."""
    if not env:
        return {}
    items = env.items() if isinstance(env, dict) else (e.split("=", 1) if "=" in e else (e, "") for e in env)
    out = {}
    for k, v in items:
        out[k] = REDACTED if SENSITIVE_KEY.search(k) else redact_text(str(v))
    return out


def redact_obj(obj):
    if isinstance(obj, dict):
        return {k: (REDACTED if isinstance(k, str) and SENSITIVE_KEY.search(k) and isinstance(v, (str, int))
                    else redact_obj(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_obj(v) for v in obj]
    if isinstance(obj, str):
        return redact_text(obj)
    return obj
