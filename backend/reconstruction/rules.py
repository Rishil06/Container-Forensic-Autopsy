"""Event classification and one-line summaries. Pure functions: no Docker, no network, no DB.

Tags are *observations about an event* (e.g. 'this process is a shell'). Conclusions are produced later in correlation.py.
"""
import posixpath
import re

SHELLS = {"sh", "bash", "dash", "ash", "zsh", "ksh", "csh", "tcsh", "fish"}
DOWNLOAD_TOOLS = {"curl", "wget", "tftp", "ftpget"}
PRIV_TOOLS = {"sudo", "su", "doas", "pkexec"}
NET_TOOLS = {"nc", "ncat", "netcat", "socat"}
RECON_TOOLS = {"whoami", "id", "uname", "hostname", "ifconfig", "ps", "env", "printenv"}
BACKDOOR_PORTS = {4444, 1337, 31337, 5555, 6666, 9999, 12345}
TMP_DIRS = ("/tmp/", "/dev/shm/", "/var/tmp/")
PERSIST_PATHS = ("/etc/cron", "/var/spool/cron", "/root/.ssh/", "/etc/rc", "/etc/profile.d/", "/etc/init.d/")
SENSITIVE_RE = re.compile(
    r"(/etc/shadow|/etc/gshadow|/etc/sudoers|/srv/secrets/\S*|/run/secrets/\S*|/\.ssh/\S*|id_rsa\b|/\.aws/credentials|/proc/\d+/environ)")
INFORMATIONAL = {"DNS_PORT", "RECON", "DOCKER_EXEC", "TMP_WRITE"}
_SETUID_RE = re.compile(r"(?:^|\s)(?:[ugoa]*\+[rwx]*s|[2467][0-7]{3})(?:\s|$)")


def sensitive_paths(text: str) -> list:
    return list(dict.fromkeys(m.group(0) for m in SENSITIVE_RE.finditer(text or "")))


def proc_name(payload: dict) -> str:
    name = payload.get("name") or posixpath.basename(payload.get("exe") or "") or ""
    return name


def classify(artifact_type: str, payload: dict) -> list:
    tags = []
    if artifact_type == "PROCESS":
        name, cmd = proc_name(payload), payload.get("cmdline") or ""
        words = cmd.split()
        if name in SHELLS:
            tags.append("SHELL")
        if name in DOWNLOAD_TOOLS:
            tags.append("DOWNLOAD_TOOL")
        if name in PRIV_TOOLS or (name == "chmod" and _SETUID_RE.search(cmd)):
            tags.append("PRIV_ESC")
        if "/dev/tcp/" in cmd or "/dev/udp/" in cmd:
            tags.append("DEV_TCP")
        if name in NET_TOOLS and re.search(r"(\s-e\b|\s-c\b|exec:)", cmd):
            tags.append("NETCAT_EXEC")
        target = words[1] if words and posixpath.basename(words[0]) in SHELLS and len(words) > 1 else (words[0] if words else "")
        exe = payload.get("exe") or ""
        if any(p.startswith(TMP_DIRS) for p in (target, exe) if p):
            tags.append("EXEC_FROM_TMP")
        if sensitive_paths(cmd):
            tags.append("SENSITIVE_PATH")
        if name in RECON_TOOLS:
            tags.append("RECON")
    elif artifact_type == "NETWORK":
        port = payload.get("dst_port")
        if payload.get("direction") == "outbound" and port in BACKDOOR_PORTS:
            tags.append("BACKDOOR_PORT")
        if port == 53:
            tags.append("DNS_PORT")
    elif artifact_type in ("FILE", "FILE_CONTENT"):
        path, op = payload.get("path") or "", payload.get("operation") or ""
        base = posixpath.basename(path)
        if op in ("create", "write", "rename") and path.startswith(TMP_DIRS):
            tags.append("TMP_WRITE")
            if base.startswith("."):
                tags.append("HIDDEN_FILE")
        if op in ("create", "write", "rename") and path.startswith(PERSIST_PATHS):
            tags.append("PERSISTENCE_PATH")
        if sensitive_paths(path):
            tags.append("SENSITIVE_PATH")
        if op == "delete" and path.startswith("/var/log/"):
            tags.append("LOG_DELETION")
    elif artifact_type == "LIFECYCLE":
        if str(payload.get("action", "")).startswith("exec"):
            tags.append("DOCKER_EXEC")
    return tags


def is_suspicious(tags: list) -> bool:
    return any(t not in INFORMATIONAL for t in tags)


def category(artifact_type: str) -> str:
    return {"PROCESS": "process", "NETWORK": "network", "FILE": "file", "FILE_CONTENT": "file",
            "LIFECYCLE": "lifecycle", "CONFIG": "config", "GAP": "gap", "INFRA": "infra"}.get(artifact_type, "other")


def summarize(artifact_type: str, p: dict) -> str:
    if artifact_type == "LIFECYCLE":
        a = p.get("action", "event")
        if a == "create":
            return f"Container created from image {p.get('image', 'unknown')}"
        if a.startswith("exec"):
            code = f" (exit code {p['exit_code']})" if p.get("exit_code") is not None else ""
            return f"{a}: {p.get('exec_command') or p.get('detail') or ''}{code}".strip()
        if a == "die":
            return f"Container process exited (exit code {p.get('exit_code', '?')})"
        return f"Container {a}"
    if artifact_type == "PROCESS":
        return (f"Process executed: {p.get('cmdline') or p.get('exe') or p.get('name')} "
                f"(pid {p.get('pid')}, ppid {p.get('ppid')}, uid {p.get('uid')})")
    if artifact_type == "NETWORK":
        return (f"{p.get('direction', '?').capitalize()} {str(p.get('proto', '')).upper()} "
                f"{p.get('src_ip')}:{p.get('src_port')} -> {p.get('dst_ip')}:{p.get('dst_port')} "
                f"by {p.get('proc_name') or 'unknown'} (pid {p.get('pid')})")
    if artifact_type == "FILE":
        if p.get("operation") == "diff_snapshot":
            return f"Filesystem diff snapshot: {p.get('new_change_count', 0)} new change(s)"
        return f"File {p.get('operation')}: {p.get('path')} by {p.get('proc_name') or 'unknown'} (pid {p.get('pid')})"
    if artifact_type == "FILE_CONTENT":
        h = (p.get("file_sha256") or "")[:12]
        return f"File content acquired: {p.get('path')} ({p.get('size')} bytes, sha256 {h}...)"
    if artifact_type == "CONFIG":
        return "Container configuration snapshot (secrets redacted)"
    if artifact_type == "GAP":
        return f"Evidence gap: {p.get('reason')}"
    return artifact_type
