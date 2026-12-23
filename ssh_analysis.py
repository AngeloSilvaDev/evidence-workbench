"""Local OpenSSH text parsing, alert rules, and Markdown rendering."""

from collections import deque
from datetime import datetime, timedelta, timezone
import ipaddress
import re

SSH_FAILURE_THRESHOLD = 5
SSH_ALERT_LIMIT = 25
SSH_CORRELATION_WINDOW = timedelta(minutes=10)

SSH_PROCESS = re.compile(r"\bsshd(?:-session|-auth)?(?:\[\d+\])?:\s+", re.I)
ACCEPTED_RE = re.compile(r"accepted (?:password|publickey|keyboard-interactive|hostbased)\b", re.I)
FAILED_RE = re.compile(r"failed (?:password|publickey|keyboard-interactive|hostbased)\b", re.I)
INVALID_RE = re.compile(r"invalid user\b", re.I)
PAM_FAILURE = re.compile(r"pam_\w+\(sshd(?:-session|-auth)?:auth\):\s*authentication failure\b", re.I)
SSH_TIMESTAMP = re.compile(
    r"^(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
    r"|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})(?=\s|$)"
)
SSH_ACCOUNT_DISPLAY = re.compile(r"[^\w.@-]")

SRC_PATTERNS = [
    re.compile(r"\bfrom\s+([0-9a-fA-F:.]+)\s+port\s+\d+", re.I),
    re.compile(r"\binvalid user\s+\S+\s+([0-9a-fA-F:.]+)\s+port\s+\d+", re.I),
    re.compile(r"\brhost=([^\s]+)"),
]
USER_PATTERNS = [
    re.compile(r"\bfor\s+(?:invalid user\s+)?(\S+)\s+from\b", re.I),
    re.compile(r"\binvalid user\s+(\S+)", re.I),
    re.compile(r"\buser=(\S+)", re.I),
]

def classify_ssh(line):
    process = SSH_PROCESS.search(line)
    message = line[process.end():] if process else line.lstrip()
    if ACCEPTED_RE.match(message):
        return "accepted"
    if FAILED_RE.match(message):
        return "failed_auth"
    if PAM_FAILURE.match(message):
        return "pam_auth_failure"
    if INVALID_RE.match(message):
        return "invalid_user"
    return None

def ssh_source(line):
    for rx in SRC_PATTERNS:
        m = rx.search(line)
        if m:
            try:
                return str(ipaddress.ip_address(m.group(1).split("%", 1)[0]))
            except ValueError:
                continue
    return None

def ssh_account(line):
    for rx in USER_PATTERNS:
        m = rx.search(line)
        if m and m.group(1):
            return m.group(1)
    return None

def ssh_parse(lines):
    sources = {}
    timed_events = {}
    counts = {"failed_auth": 0, "invalid_user": 0, "pam_auth_failure": 0, "accepted": 0}
    no_source = 0
    for i, line in enumerate(lines, 1):
        kind = classify_ssh(line)
        if not kind: continue
        counts[kind] += 1
        ip = ssh_source(line)
        acct = ssh_account(line)
        if ip and kind in {"accepted", "failed_auth", "pam_auth_failure", "invalid_user"}:
            timestamp = ssh_event_time(line)
            if timestamp is not None:
                basis, instant = timestamp
                timed_events.setdefault((ip, basis), []).append((instant, i, kind, acct))
        if kind == "accepted":
            continue
        if not ip:
            no_source += 1
            continue
        s = sources.setdefault(ip, {"matching_lines": 0, "by_type": {}, "accounts": {}, "failed_auth_lines": []})
        s["matching_lines"] += 1
        s["by_type"][kind] = s["by_type"].get(kind, 0) + 1
        if acct: s["accounts"][acct] = s["accounts"].get(acct, 0) + 1
        if kind == "failed_auth":
            if len(s["failed_auth_lines"]) < SSH_FAILURE_THRESHOLD:
                s["failed_auth_lines"].append(i)
            s["last_failed_auth_line"] = i
    for s in sources.values():
        s["accounts"] = dict(sorted(s["accounts"].items(), key=lambda kv: -kv[1])[:10])
    sources = dict(sorted(sources.items(), key=lambda kv: -kv[1]["matching_lines"]))
    return {"total_lines": len(lines), "event_counts": counts, "failures_without_source_ip": no_source,
            "failed_sources": sources, "timed_events": timed_events}

def ssh_event_time(line):
    match = SSH_TIMESTAMP.match(line)
    if not match:
        return None
    value = match[0]
    try:
        if value[0].isalpha():
            month, day, clock = value.split()
            month_number = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split().index(month) + 1
            return "syslog", datetime.fromisoformat(f"2000-{month_number:02}-{int(day):02}T{clock}")
        instant = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if instant.tzinfo is None:
            return "local", instant
        return "utc", instant.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def correlate_ssh(events):
    """Match account-specific logins and source-wide failure bursts in comparable clocks."""
    pairs = {}
    bursts = {}
    for (ip, _), group in events.items():
        pending = {}
        recent = deque()
        for instant, line, kind, account in sorted(group):
            if kind == "failed_auth":
                recent.append((instant, line))
                while instant - recent[0][0] > SSH_CORRELATION_WINDOW:
                    recent.popleft()
                if len(recent) >= SSH_FAILURE_THRESHOLD and ip not in bursts:
                    bursts[ip] = sorted(number for _, number in recent)
            if not account:
                continue
            if kind == "accepted":
                failures = pending.pop(account, ())
                while failures and instant - failures[0][0] > SSH_CORRELATION_WINDOW:
                    failures.popleft()
                if failures:
                    pairs.setdefault(ip, sorted([failures[0][1], line]))
            else:
                pending.setdefault(account, deque()).append((instant, line))
    return pairs, bursts


def ssh_alerts(parsed):
    alerts = []
    correlations, bursts = correlate_ssh(parsed["timed_events"])
    timed_sources = {
        ip for (ip, _), group in parsed["timed_events"].items()
        if any(kind == "failed_auth" for _, _, kind, _ in group)
    }
    for ip, source in parsed["failed_sources"].items():
        if ip in correlations:
            alerts.append({
                "rule": "Falha seguida de login aceito da mesma conta e origem em até 10 minutos",
                "severity": "MEDIUM",
                "source": ip,
                "lines": correlations[ip],
            })
        failures = source["by_type"].get("failed_auth", 0)
        if ip in bursts:
            alerts.append({
                "rule": f"{SSH_FAILURE_THRESHOLD} falhas explícitas em até 10 minutos",
                "severity": "LOW",
                "source": ip,
                "lines": bursts[ip],
            })
        elif failures >= SSH_FAILURE_THRESHOLD and ip not in timed_sources:
            alerts.append({
                "rule": f"{failures} falhas no arquivo sem horários utilizáveis para confirmar uma rajada",
                "severity": "LOW",
                "source": ip,
                "lines": sorted(set(source["failed_auth_lines"] + [source["last_failed_auth_line"]])),
            })
    return sorted(alerts, key=lambda alert: alert["severity"] != "MEDIUM")


def ssh_local_analysis(raw):
    lines = raw.splitlines()
    parsed = ssh_parse(lines)
    alerts = ssh_alerts(parsed)
    counts = parsed["event_counts"]
    sections = [
        "## Análise local de autenticação",
        f"- Linhas analisadas: {parsed['total_lines']}",
        f"- Eventos SSH: falhas explícitas {counts['failed_auth']} · usuários inválidos {counts['invalid_user']} · "
        f"falhas PAM {counts['pam_auth_failure']} · logins aceitos {counts['accepted']}",
        f"- Eventos de falha sem origem identificada: {parsed['failures_without_source_ip']}",
        f"- Alertas: {len(alerts)}",
    ]
    if not any(counts.values()):
        sections.append("- Nenhum evento de autenticação SSH reconhecido. Use um log exportado em texto.")
    if parsed["failed_sources"]:
        sections.extend(["", "### Origens com mais eventos de falha"])
        for ip, source in list(parsed["failed_sources"].items())[:5]:
            accounts = ", ".join(
                f"{SSH_ACCOUNT_DISPLAY.sub('?', account[:80])} ({count})" for account, count in source["accounts"].items()
            )
            sections.append(f"- {ip} · {source['matching_lines']} eventos")
            if accounts:
                sections.append(f"    Contas observadas: {accounts}")
    if len(alerts) > SSH_ALERT_LIMIT:
        sections.append(f"- Exibindo os primeiros {SSH_ALERT_LIMIT} alertas, em ordem de severidade.")

    for alert in alerts[:SSH_ALERT_LIMIT]:
        references = alert["lines"]
        if all(ssh_event_time(lines[number - 1]) is not None for number in references):
            times = sorted((ssh_event_time(lines[number - 1])[1], SSH_TIMESTAMP.match(lines[number - 1])[0])
                           for number in references)
            period = f"{times[0][1]} a {times[-1][1]}"
        else:
            period = "horários indisponíveis"
        sections.extend([
            "",
            f"### {alert['severity']} · {alert['rule']}",
            f"- Origem: `{alert['source']}`",
            f"- Período das linhas citadas: {period} (L{references[0]} a L{references[-1]})",
            "",
        ])
        for number in references:
            excerpt = lines[number - 1]
            if len(excerpt) > 300:
                excerpt = excerpt[:300] + "…"
            sections.append(f"    L{number}: {excerpt}")
    if alerts:
        sections.extend(["", "A correlação usa a origem registrada e deve ser revisada no log original."])

    summary = {"total_lines": parsed["total_lines"], "event_counts": counts,
               "alert_count": len(alerts), "alerts": alerts[:SSH_ALERT_LIMIT]}
    severity = alerts[0]["severity"] if alerts else "INFO"
    return "\n".join(sections), severity, summary
