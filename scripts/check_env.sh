#!/usr/bin/env bash
# Pre-flight checks
ok(){ printf '  [ok] %s\n' "$*"; }; bad(){ printf '  [!!] %s\n' "$*"; }
echo "Kernel: $(uname -r)"; v=$(uname -r | cut -d. -f1,2); awk "BEGIN{exit !($v >= 5.8)}" && ok "kernel >= 5.8" || bad "kernel too old for modern eBPF"
[ "$(uname -s)" = Linux ] && ok "Linux" || bad "not Linux"
docker info >/dev/null 2>&1 && ok "docker reachable" || bad "docker not reachable (group / daemon)"
docker compose version >/dev/null 2>&1 && ok "docker compose" || bad "docker compose plugin missing"
python3 -c 'import sys; assert sys.version_info>=(3,10)' 2>/dev/null && ok "python >= 3.10" || bad "python >= 3.10 needed"
command -v node >/dev/null && ok "node $(node -v)" || bad "node not installed (only needed for the dashboard)"
[ -S /sys/kernel/btf/vmlinux ] || [ -e /sys/kernel/btf/vmlinux ] && ok "BTF available (modern eBPF ok)" || bad "/sys/kernel/btf/vmlinux missing: modern eBPF may not work"
