import json
from scanner.core.bfla_models import BFLACandidate, BFLAResult, UserRole
from scanner.reporting.report_generator import (
    build_scan_report,
    export_html_report,
    export_json_report,
    render_html_report,
)


def _sample_results():
    bfla_confirmed = BFLAResult(
        candidate=BFLACandidate(path="/users/v1/_debug", method="GET", vector="privilege_downgrade"),
        tested_user="anonymous",
        tested_role=UserRole.ANONYMOUS,
        status_code=200,
        verdict="BFLA_CONFIRMED",
        reason="Yetkisiz debug verisine erisildi.",
        sensitive_fields={"users[0].password": "pass1"},
    )
    bfla_safe = BFLAResult(
        candidate=BFLACandidate(
            path="/users/v1/olmayan_test", method="DELETE", vector="privilege_downgrade", is_destructive=True
        ),
        tested_user="userA",
        tested_role=UserRole.USER,
        status_code=401,
        verdict="LIKELY_SAFE",
        reason="HTTP 401 ile reddedildi.",
    )
    bola_finding = {
        "method": "GET",
        "path": "/identity/api/v2/vehicle/1234/location",
        "attacker": "userB",
        "status_code": 200,
        "verdict": "BOLA_CONFIRMED",
        "reason": "Kurbana ait konum ve e-posta verisi sızdı.",
        "sensitive_fields": {"owner.email": "victim@example.com"},
    }
    return [bfla_confirmed, bfla_safe], [bola_finding]


def test_build_scan_report_summary_counts():
    bfla_list, bola_list = _sample_results()
    report = build_scan_report(target="VAmPI + crAPI", bfla_results=bfla_list, bola_results=bola_list)

    assert report.summary["total"] == 3
    assert report.summary["confirmed"] == 2
    assert report.summary["likely_safe"] == 1
    assert report.summary["needs_review"] == 0
    assert report.summary["bfla_count"] == 2
    assert report.summary["bola_count"] == 1


def test_export_json_report_writes_valid_json(tmp_path):
    bfla_list, bola_list = _sample_results()
    report = build_scan_report(target="vampi", bfla_results=bfla_list, bola_results=bola_list)
    out_file = export_json_report(report, tmp_path / "scan_report.json")

    assert out_file.exists()
    loaded = json.loads(out_file.read_text(encoding="utf-8"))
    assert loaded["target"] == "vampi"
    assert loaded["summary"]["confirmed"] == 2
    assert len(loaded["findings"]) == 3


def test_export_html_report_creates_document(tmp_path):
    bfla_list, bola_list = _sample_results()
    report = build_scan_report(target="vampi", bfla_results=bfla_list, bola_results=bola_list)
    out_file = export_html_report(report, tmp_path / "scan_report.html")

    assert out_file.exists()
    content = out_file.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in content
    assert "BFLA_CONFIRMED" in content
    assert "BOLA_CONFIRMED" in content
    assert "/users/v1/_debug" in content


def test_render_html_escapes_untrusted_characters():
    xss_candidate = BFLACandidate(path="/admin/<script>alert(1)</script>", method="GET", vector="privilege_downgrade")
    bfla = BFLAResult(
        candidate=xss_candidate,
        tested_user="userA",
        tested_role=UserRole.USER,
        status_code=200,
        verdict="NEEDS_REVIEW",
        reason="Raw <img src=x onerror=alert(1)> response",
    )
    report = build_scan_report(target="<b>target</b>", bfla_results=[bfla])
    html_out = render_html_report(report)

    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
    assert "&lt;b&gt;target&lt;/b&gt;" in html_out
