from src.analyzer import analyze

def test_detects_repeated_failures():
    lines = [
        "2026-11-28T09:00:01Z host sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2"
    ] * 5
    result = analyze(lines)
    assert result["alert_count"] == 1
    assert result["alerts"][0]["severity"] == "HIGH"
