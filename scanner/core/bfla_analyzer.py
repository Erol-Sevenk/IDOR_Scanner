import json
from typing import Any, Optional
from deepdiff import DeepDiff
from scanner.core.bfla_models import BFLACandidate, BFLAResult, UserRole
from scanner.core.endpoint_classifier import is_admin_or_internal_path
from scanner.core.sensitive_fields import extract_sensitive_values

SOFT_DENY_PATTERNS = (
    "only admins",
    "admin only",
    "unauthorized",
    "forbidden",
    "permission denied",
    "access denied",
    "not authorized",
    "invalid token",
    "no authorization token",
    "insufficient privileges",
    "must be admin",
)

SUCCESS_ACTION_KEYWORDS = (
    "deleted",
    "removed",
    "updated",
    "created",
    "success",
)


def detect_soft_deny(raw_text: str) -> Optional[str]:
    lowered = (raw_text or "").lower()
    for pattern in SOFT_DENY_PATTERNS:
        if pattern in lowered:
            return pattern
    return None


def _safe_extract_sensitive(parsed_json: Any) -> dict[str, str]:
    if isinstance(parsed_json, dict):
        extracted = extract_sensitive_values(parsed_json)
    elif isinstance(parsed_json, list):
        extracted = extract_sensitive_values({"root": parsed_json})
    else:
        return {}
    return {k: str(v) for k, v in extracted.items()}


def _compute_baseline_similarity(baseline_body: Any, response_body: Any) -> Optional[float]:
    if baseline_body is None or response_body is None:
        return None
    diff = DeepDiff(baseline_body, response_body, ignore_order=True, get_deep_distance=True)
    distance = float(diff.get("deep_distance", 0.0))
    return max(0.0, min(1.0, round(1.0 - distance, 3)))


def _has_multi_record_list(parsed_json: Any) -> bool:
    if isinstance(parsed_json, list) and len(parsed_json) >= 2:
        return all(isinstance(item, dict) for item in parsed_json[:2])
    if isinstance(parsed_json, dict):
        for val in parsed_json.values():
            if isinstance(val, list) and len(val) >= 2 and isinstance(val[0], dict):
                return True
    return False


def analyze_bfla_response(
    candidate: BFLACandidate,
    tested_user: str,
    tested_role: UserRole,
    status_code: int,
    raw_text: str = "",
    parsed_json: Any = None,
    admin_baseline_json: Any = None,
) -> BFLAResult:
    """
    4 katmanli baglam-farkinda BFLA karar agaci.
    """
    if parsed_json is None and raw_text:
        try:
            parsed_json = json.loads(raw_text)
        except (ValueError, TypeError):
            parsed_json = None

    effective_text = raw_text or (json.dumps(parsed_json) if parsed_json is not None else "")

    # Katman 1: Kesin reddetme kodlari
    if status_code in (401, 403, 405):
        return BFLAResult(
            candidate=candidate,
            tested_user=tested_user,
            tested_role=tested_role,
            status_code=status_code,
            verdict="LIKELY_SAFE",
            reason=f"Yetki veya metot kontrolu tarafindan reddedildi (HTTP {status_code}).",
        )

    # Katman 2: Yumusak reddetme (Soft-Deny) kontrolu (JSON + duz metin)
    deny_match = detect_soft_deny(effective_text)
    if deny_match is not None:
        return BFLAResult(
            candidate=candidate,
            tested_user=tested_user,
            tested_role=tested_role,
            status_code=status_code,
            verdict="LIKELY_SAFE",
            reason=f"Yanit govdesinde yumusak reddetme ifadesi yakalandi: '{deny_match}'.",
            soft_deny_detected=True,
        )

    # Katman 3: Admin/dahili yollarinda is mantigi 404 kontrolu (crAPI bulgusu)
    if status_code == 404:
        if candidate.expected_min_role == UserRole.ADMIN and is_admin_or_internal_path(candidate.path):
            return BFLAResult(
                candidate=candidate,
                tested_user=tested_user,
                tested_role=tested_role,
                status_code=status_code,
                verdict="NEEDS_REVIEW",
                reason=(
                    "Admin/dahili uc noktasi 401/403 yerine is mantigi 404 dondu; "
                    "yetkilendirme katmani atlanmis olabilir (gercek ID ile dogrulama gerekir)."
                ),
            )
        return BFLAResult(
            candidate=candidate,
            tested_user=tested_user,
            tested_role=tested_role,
            status_code=status_code,
            verdict="LIKELY_SAFE",
            reason="Kaynak bulunamadi (HTTP 404).",
        )

    # Diger 4xx / 5xx durumlari
    if status_code >= 400:
        return BFLAResult(
            candidate=candidate,
            tested_user=tested_user,
            tested_role=tested_role,
            status_code=status_code,
            verdict="LIKELY_SAFE",
            reason=f"Istemci veya sunucu hatasi dondu (HTTP {status_code}).",
        )

    # Katman 4: Basarili yanit (2xx) analizi
    sensitive = _safe_extract_sensitive(parsed_json)
    similarity = _compute_baseline_similarity(admin_baseline_json, parsed_json)

    # 4a) Admin referans (baseline) karsilastirmasi varsa
    if similarity is not None and similarity >= 0.7:
        return BFLAResult(
            candidate=candidate,
            tested_user=tested_user,
            tested_role=tested_role,
            status_code=status_code,
            verdict="BFLA_CONFIRMED",
            reason=(
                f"Dusuk yetkili ({tested_role.value}) yaniti admin referans yanitiyla "
                f"yuksek yapisal benzerlik gosterdi (similarity={similarity})."
            ),
            sensitive_fields=sensitive,
            baseline_similarity=similarity,
        )

    # 4b) Admin referansi yoksa: hassas alan, coklu kayit veya basarili aksiyon mesaji
    if sensitive or _has_multi_record_list(parsed_json):
        return BFLAResult(
            candidate=candidate,
            tested_user=tested_user,
            tested_role=tested_role,
            status_code=status_code,
            verdict="BFLA_CONFIRMED",
            reason=(
                f"Yetkisiz rol ({tested_role.value}) HTTP {status_code} ile hassas veri "
                f"veya coklu kayit erisimi sagladi ({len(sensitive)} hassas alan)."
            ),
            sensitive_fields=sensitive,
            baseline_similarity=similarity,
        )

    lowered_body = effective_text.lower()
    if candidate.is_destructive and any(kw in lowered_body for kw in SUCCESS_ACTION_KEYWORDS):
        return BFLAResult(
            candidate=candidate,
            tested_user=tested_user,
            tested_role=tested_role,
            status_code=status_code,
            verdict="BFLA_CONFIRMED",
            reason=f"Yetkisiz rol ({tested_role.value}) yikici fonksiyonu basariyla yuruttugu goruldu (HTTP {status_code}).",
            baseline_similarity=similarity,
        )

    return BFLAResult(
        candidate=candidate,
        tested_user=tested_user,
        tested_role=tested_role,
        status_code=status_code,
        verdict="NEEDS_REVIEW",
        reason=(
            f"HTTP {status_code} dondu ancak belirgin hassas veri veya admin referans "
            "eslesmesi tespit edilemedi; manuel inceleme onerilir."
        ),
        baseline_similarity=similarity,
    )
