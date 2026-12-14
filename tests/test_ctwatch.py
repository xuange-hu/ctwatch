import json
import subprocess
import sys

from ctwatch import Cert, analyze, is_lookalike, levenshtein, render_text


def test_levenshtein():
    assert levenshtein("kitten", "sitting") == 3
    assert levenshtein("example", "example") == 0
    assert levenshtein("", "abc") == 3


def test_homoglyph_detection():
    hit, why = is_lookalike("rnicrosoft.com", "microsoft.com")
    assert hit and "homoglyph" in why or "edit" in why
    hit2, _ = is_lookalike("examp1e.com", "example.com")
    assert hit2


def test_legitimate_domain_not_flagged():
    hit, why = is_lookalike("example.com", "example.com")
    assert not hit and why == "legitimate"
    hit2, _ = is_lookalike("sub.example.com", "example.com")
    assert not hit2


def test_wildcard_and_issuer_findings():
    certs = [Cert(0, "*.example.com", "Evil CA", "2026", ("alt.example.com",))]
    rep = analyze(certs, ["example.com"], ["DigiCert"])
    codes = {f.rule for f in rep.findings}
    assert "CW001" in codes and "CW003" in codes


def test_lookalike_is_critical():
    certs = [Cert(0, "rnicrosoft.com", "DigiCert", "2026")]
    rep = analyze(certs, ["microsoft.com"])
    assert any(f.rule == "CW002" and f.severity == "critical" for f in rep.findings)


def test_empty_honest_note():
    rep = analyze([], ["example.com"])
    assert rep.findings == []
    assert "completeness is not verified" in " ".join(rep.notes)


def test_load_certs_dict_and_list():
    assert len(analyze([Cert.from_dict({"domain": "x"}, 0)], []).findings) >= 0
    from ctwatch import load_certs
    a = load_certs('[{"domain":"a.com"}]')
    b = load_certs('{"entries":[{"domain":"a.com"}]}')
    assert len(a) == len(b) == 1


def test_two_formats(tmp_path):
    certs = [Cert(0, "examp1e.com", "Evil CA", "2026")]
    rep = analyze(certs, ["example.com"], ["DigiCert"])
    data = rep.as_dict()
    text = render_text(rep)
    assert str(data["finding_count"]) in text
    for f in data["findings"]:
        assert f["rule"] in text


def test_cli_demo(tmp_path):
    out = tmp_path / "demo"
    j = subprocess.run([sys.executable, "-m", "ctwatch", "demo", "--dir", str(out), "--format", "json"],
                       capture_output=True, text=True)
    assert j.returncode == 0
    payload = json.loads(j.stdout)
    assert payload["certs_seen"] == 4
    assert payload["finding_count"] >= 3
