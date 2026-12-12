import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Sequence
from pydantic import BaseModel, Field

from scanner.core.bfla_models import BFLAResult

FindingSeverity = Literal["HIGH", "MEDIUM", "INFO"]


class ReportFinding(BaseModel):
    category: Literal["BOLA", "BFLA"]
    method: str
    path: str
    vector: str
    actor: str
    role: str
    status_code: int
    verdict: str
    severity: FindingSeverity
    reason: str
    evidence: dict[str, Any] = Field(default_factory=dict)


class ScanReport(BaseModel):
    target: str
    generated_at: str
    summary: dict[str, int]
    findings: list[ReportFinding]


def _severity_for_verdict(verdict: str) -> FindingSeverity:
    if verdict in ("BOLA_CONFIRMED", "BFLA_CONFIRMED"):
        return "HIGH"
    if verdict == "NEEDS_REVIEW":
        return "MEDIUM"
    return "INFO"


def finding_from_bfla(result: BFLAResult) -> ReportFinding:
    evidence: dict[str, Any] = {
        "soft_deny_detected": result.soft_deny_detected,
        "sensitive_fields": result.sensitive_fields,
    }
    if result.baseline_similarity is not None:
        evidence["baseline_similarity"] = result.baseline_similarity
    if result.candidate.source_path and result.candidate.source_path != result.candidate.path:
        evidence["source_path"] = result.candidate.source_path

    return ReportFinding(
        category="BFLA",
        method=result.candidate.method,
        path=result.candidate.path,
        vector=result.candidate.vector,
        actor=result.tested_user,
        role=result.tested_role.value,
        status_code=result.status_code,
        verdict=result.verdict,
        severity=_severity_for_verdict(result.verdict),
        reason=result.reason,
        evidence=evidence,
    )


def finding_from_bola(result: Any) -> ReportFinding:
    """
    Mevcut BOLA sonuc nesnelerini (Pydantic model veya dict) ortak rapor semasina donusturur.
    """
    data = result.model_dump() if hasattr(result, "model_dump") else dict(result)
    verdict = str(data.get("verdict", "NEEDS_REVIEW"))
    sensitive = data.get("sensitive_fields") or data.get("leaked_fields") or {}

    return ReportFinding(
        category="BOLA",
        method=str(data.get("method", "GET")).upper(),
        path=str(data.get("path") or data.get("endpoint") or "/"),
        vector="horizontal_bola",
        actor=str(data.get("attacker") or data.get("tested_user") or "userB"),
        role="user",
        status_code=int(data.get("status_code", 0)),
        verdict=verdict,
        severity=_severity_for_verdict(verdict),
        reason=str(data.get("reason") or data.get("details") or ""),
        evidence={"sensitive_fields": sensitive} if sensitive else {},
    )


def build_scan_report(
    target: str,
    bfla_results: Sequence[BFLAResult] = (),
    bola_results: Sequence[Any] = (),
) -> ScanReport:
    findings: list[ReportFinding] = [finding_from_bola(r) for r in bola_results]
    findings.extend(finding_from_bfla(r) for r in bfla_results)

    confirmed = sum(1 for f in findings if f.verdict in ("BOLA_CONFIRMED", "BFLA_CONFIRMED"))
    needs_review = sum(1 for f in findings if f.verdict == "NEEDS_REVIEW")
    likely_safe = sum(1 for f in findings if f.verdict == "LIKELY_SAFE")

    summary = {
        "total": len(findings),
        "confirmed": confirmed,
        "needs_review": needs_review,
        "likely_safe": likely_safe,
        "bola_count": sum(1 for f in findings if f.category == "BOLA"),
        "bfla_count": sum(1 for f in findings if f.category == "BFLA"),
    }

    return ScanReport(
        target=target,
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        summary=summary,
        findings=findings,
    )


def export_json_report(report: ScanReport, output_path: str | Path) -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report.model_dump(), indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def _badge_class(verdict: str) -> str:
    if verdict in ("BOLA_CONFIRMED", "BFLA_CONFIRMED"):
        return "badge-high"
    if verdict == "NEEDS_REVIEW":
        return "badge-medium"
    return "badge-safe"


def render_html_report(report: ScanReport) -> str:
    rows_html: list[str] = []
    for f in report.findings:
        evidence_str = json.dumps(f.evidence, ensure_ascii=False) if f.evidence else "-"
        row = (
            "<tr>"
            f"<td><strong>{html.escape(f.category)}</strong><br><small>{html.escape(f.vector)}</small></td>"
            f"<td><code>{html.escape(f.method)} {html.escape(f.path)}</code></td>"
            f"<td>{html.escape(f.actor)} <small>({html.escape(f.role)})</small></td>"
            f"<td>{f.status_code}</td>"
            f"<td><span class=\"badge {_badge_class(f.verdict)}\">{html.escape(f.verdict)}</span></td>"
            f"<td>{html.escape(f.reason)}<div class=\"evidence\">{html.escape(evidence_str)}</div></td>"
            "</tr>"
        )
        rows_html.append(row)

    table_body = "\n".join(rows_html) or "<tr><td colspan=\"6\">Bulgu kaydedilmedi.</td></tr>"
    s = report.summary

    css = (
        "body{font-family:system-ui,-apple-system,sans-serif;background:#f8fafc;color:#0f172a;margin:0;padding:24px;}"
        ".container{max-width:1180px;margin:0 auto;}"
        "header{background:#0f172a;color:#f8fafc;padding:20px 24px;border-radius:10px;margin-bottom:20px;}"
        "header h1{margin:0 0 6px 0;font-size:22px;}"
        "header p{margin:0;color:#cbd5e1;font-size:14px;}"
        ".cards{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:20px;}"
        ".card{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:16px;}"
        ".card .label{font-size:12px;text-transform:uppercase;color:#64748b;}"
        ".card .value{font-size:28px;font-weight:700;margin-top:4px;}"
        ".val-high{color:#dc2626;}.val-med{color:#d97706;}.val-safe{color:#16a34a;}"
        "table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e2e8f0;border-radius:10px;overflow:hidden;}"
        "th,td{padding:12px 14px;text-align:left;border-bottom:1px solid #e2e8f0;vertical-align:top;font-size:14px;}"
        "th{background:#f1f5f9;font-size:12px;text-transform:uppercase;color:#475569;}"
        "code{background:#f1f5f9;padding:2px 6px;border-radius:4px;font-size:13px;}"
        ".badge{display:inline-block;padding:4px 8px;border-radius:999px;font-size:12px;font-weight:600;}"
        ".badge-high{background:#fee2e2;color:#991b1b;}"
        ".badge-medium{background:#fef3c7;color:#92400e;}"
        ".badge-safe{background:#dcfce7;color:#166534;}"
        ".evidence{margin-top:6px;font-family:monospace;font-size:12px;color:#475569;word-break:break-all;}"
    )

    return (
        "<!DOCTYPE html>\n"
        "<html lang=\"tr\">\n"
        "<head>\n"
        "  <meta charset=\"UTF-8\">\n"
        f"  <title>API Security Scan Report - {html.escape(report.target)}</title>\n"
        f"  <style>{css}</style>\n"
        "</head>\n"
        "<body>\n"
        "  <div class=\"container\">\n"
        "    <header>\n"
        "      <h1>IDOR_Scanner — BOLA &amp; BFLA Guvenlik Tarama Raporu</h1>\n"
        f"      <p>Hedef: {html.escape(report.target)} | Olusturulma (UTC): {html.escape(report.generated_at)}</p>\n"
        "    </header>\n"
        "    <section class=\"cards\">\n"
        f"      <div class=\"card\"><div class=\"label\">Toplam Kontrol</div><div class=\"value\">{s['total']}</div></div>\n"
        f"      <div class=\"card\"><div class=\"label\">Dogrulanan (Confirmed)</div><div class=\"value val-high\">{s['confirmed']}</div></div>\n"
        f"      <div class=\"card\"><div class=\"label\">Inceleme Gerekli</div><div class=\"value val-med\">{s['needs_review']}</div></div>\n"
        f"      <div class=\"card\"><div class=\"label\">Guvenli (Likely Safe)</div><div class=\"value val-safe\">{s['likely_safe']}</div></div>\n"
        "    </section>\n"
        "    <table>\n"
        "      <thead>\n"
        "        <tr>\n"
        "          <th>Kategori</th>\n"
        "          <th>Uc Nokta</th>\n"
        "          <th>Test Rolu</th>\n"
        "          <th>HTTP</th>\n"
        "          <th>Karar</th>\n"
        "          <th>Aciklama &amp; Kanit</th>\n"
        "        </tr>\n"
        "      </thead>\n"
        "      <tbody>\n"
        f"        {table_body}\n"
        "      </tbody>\n"
        "    </table>\n"
        "  </div>\n"
        "</body>\n"
        "</html>\n"
    )


def export_html_report(report: ScanReport, output_path: str | Path) -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_html_report(report), encoding="utf-8")
    return path
