"""Fixed, small SSH triage cases. Labels are hypotheses about review priority."""
from ssh_analysis import ssh_local_analysis


def event(minute, user="alice", ip="192.0.2.1", outcome="Failed"):
    return (f"2026-01-01T00:{minute:02}:00Z demo sshd: {outcome} password for {user} "
            f"from {ip} port 22")


def cases():
    yield "five failures in four minutes", True, [event(i) for i in range(5)]
    yield "IPv6 burst reversed", True, [event(i, ip="2001:db8::1") for i in reversed(range(5))]
    yield "same account burst then success", True, [event(i) for i in range(5)] + [event(5, outcome="Accepted")]
    yield "distributed failures", True, [event(1, ip=f"192.0.2.{i}") for i in range(1, 9)]
    yield "legitimate isolated success", False, [event(0, outcome="Accepted")]
    yield "unrelated accounts behind NAT", False, [event(0), event(1, user="bob", outcome="Accepted")]
    yield "spread-out failures", False, [event(i*12) for i in range(5)]
    yield "legitimate typo then success", False, [event(1), event(2, outcome="Accepted")]
    yield "unrecognized input", False, ["no authentication data"]


def evaluate(analyze):
    counts = {"TP": 0, "TN": 0, "FP": 0, "FN": 0}
    for name, expected, lines in cases():
        flagged = analyze("\n".join(lines))[2]["alert_count"] > 0
        key = ("T" if flagged == expected else "F") + ("P" if flagged else "N")
        counts[key] += 1
        print(key, name)
    print(counts)
    tp, fp, fn = counts["TP"], counts["FP"], counts["FN"]
    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn)
    f1 = 2 * tp / (2 * tp + fp + fn)
    print(f"precision={precision:.3f} recall={recall:.3f} F1={f1:.3f}")


if __name__ == "__main__":
    evaluate(ssh_local_analysis)
