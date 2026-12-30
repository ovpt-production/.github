#!/usr/bin/env bash
# OVPT Cloud Runner Egress Audit & Guard ($0 · GitHub-hosted ubuntu-24.04)
#
# Records all outbound non-loopback TCP/UDP connection attempts via nftables/iptables
# and emits an explicit egress telemetry proof to GITHUB_STEP_SUMMARY.
#
# Usage:
#   bash cloud_egress_guard.sh start   # installs lightweight OUTPUT audit log rule
#   bash cloud_egress_guard.sh report  # parses kernel log, flags unexpected destinations
set -euo pipefail

CMD="${1:-report}"
PREFIX="OVPT-EGRESS:"
ALLOW_CIDRS_DEFAULT=(
  "127.0.0.0/8"
  "168.63.129.16/32"  # Azure Wireserver DNS on GitHub-hosted runners
)

if [[ "${RUNNER_ENVIRONMENT:-}" != "github-hosted" ]]; then
  echo "cloud_egress_guard: skipped (non-github-hosted runner; host egress sentinel handles self-hosted runners)."
  exit 0
fi

case "$CMD" in
  start)
    # Block cloud metadata endpoint immediately (defense-in-depth) and log NEW outbound connections
    sudo iptables -C OUTPUT -d 169.254.169.254/32 -j DROP 2>/dev/null \
      || sudo iptables -I OUTPUT 1 -d 169.254.169.254/32 -j DROP
    sudo iptables -C OUTPUT -m state --state NEW -o eth0 -j LOG --log-prefix "${PREFIX} " --log-level 4 2>/dev/null \
      || sudo iptables -A OUTPUT -m state --state NEW -o eth0 -j LOG --log-prefix "${PREFIX} " --log-level 4
    echo "OVPT Cloud Egress Audit armed (169.254.169.254 blocked + NEW eth0 egress logged)."
    ;;

  report)
    TMP_LOG="${RUNNER_TEMP:-/tmp}/ovpt-cloud-egress.log"
    sudo dmesg 2>/dev/null | grep -F "${PREFIX}" > "$TMP_LOG" || true
    python3 -B - "$TMP_LOG" <<'PY'
import collections, ipaddress, os, re, socket, sys

log_path = sys.argv[1]
dst_re = re.compile(r"DST=([0-9.]+).*?PROTO=(\w+)(?:.*?DPT=(\d+))?")
counts: collections.Counter[tuple[str, str, str]] = collections.Counter()
blocked_meta = 0
with open(log_path, encoding="utf-8", errors="ignore") as fh:
    for line in fh:
        m = dst_re.search(line)
        if not m:
            continue
        dst, proto, dpt = m.group(1), m.group(2), m.group(3) or "-"
        if dst == "169.254.169.254":
            blocked_meta += 1
        counts[(dst, proto, dpt)] += 1

def ptr_hint(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_loopback:
            return "local/infra"
    except ValueError:
        return "-"
    try:
        socket.setdefaulttimeout(0.5)
        host, _, _ = socket.gethostbyaddr(ip)
        return host
    except OSError:
        return "(no-PTR)"

summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
lines = [
    "### OVPT Cloud Runner Egress Telemetry ($0)",
    "",
    f"- **Destinations externes uniques observées** : `{len(counts)}`",
    f"- **Tentatives métadonnées (`169.254.169.254`) bloquées** : `{blocked_meta}`",
    "",
]
if counts:
    lines.extend([
        "| IP Destination | Proto | Port | Connexions | Reverse DNS |",
        "| :--- | :---: | :---: | :---: | :--- |",
    ])
    for (dst, proto, dpt), cnt in counts.most_common(25):
        lines.append(f"| `{dst}` | `{proto}` | `{dpt}` | `{cnt}` | `{ptr_hint(dst)}` |")
else:
    lines.append("_Aucune connexion externe `eth0` enregistrée dans le tampon noyau._")
lines.append("")
out = "\n".join(lines)
print(out)
if summary_path:
    with open(summary_path, "a", encoding="utf-8") as sf:
        sf.write(out + "\n")
PY
    ;;

  *)
    echo "Usage: $0 {start|report}" >&2
    exit 2
    ;;
esac
