import re
from typing import Any, Callable, Optional, Sequence
import httpx

from scanner.core.bfla_analyzer import analyze_bfla_response
from scanner.core.bfla_models import BFLACandidate, BFLAResult, UserRole

PATH_PARAM_REGEX = re.compile(r"\{([^}]+)\}")
NUMERIC_PARAM_HINTS = ("id", "num", "count", "index", "code")
DEFAULT_NUMERIC_SENTINEL = "999999"
DEFAULT_STRING_SENTINEL = "bfla_sentinel_nonexistent"


def _default_sentinel_for(param_name: str) -> str:
    lowered = param_name.lower()
    if any(hint in lowered for hint in NUMERIC_PARAM_HINTS):
        return DEFAULT_NUMERIC_SENTINEL
    return DEFAULT_STRING_SENTINEL


def resolve_candidate_path(
    path_template: str,
    path_values: Optional[dict[str, Any]] = None,
    use_sentinel_defaults: bool = True,
) -> tuple[str, bool]:
    """
    Path icindeki {param} yer tutucularini doldurur.
    Donus: (cozulen_yol, tum_parametreler_sentinel_mi)
    """
    provided = path_values or {}
    params = PATH_PARAM_REGEX.findall(path_template)
    if not params:
        return path_template, False

    used_only_sentinels = True

    def _replace(match: re.Match) -> str:
        nonlocal used_only_sentinels
        name = match.group(1)
        if name in provided and provided[name] is not None:
            val = str(provided[name])
            if val not in (DEFAULT_NUMERIC_SENTINEL, DEFAULT_STRING_SENTINEL):
                used_only_sentinels = False
            return val
        if use_sentinel_defaults:
            return _default_sentinel_for(name)
        used_only_sentinels = False
        return match.group(0)

    resolved = PATH_PARAM_REGEX.sub(_replace, path_template)
    return resolved, used_only_sentinels


def build_session_sender(session_manager: Any, timeout: float = 10.0) -> Callable[[str, str, str], Any]:
    """
    SessionManager + httpx tabanli istek gonderici olusturur.
    user_key == 'anonymous' ise Authorization basligi gonderilmez.
    """
    base_url = session_manager.base_url.rstrip("/")

    def _send(method: str, path: str, user_key: str) -> httpx.Response:
        headers = {} if user_key == "anonymous" else session_manager.get_auth_header(user_key)
        url = f"{base_url}{path}"
        return httpx.request(method, url, headers=headers, timeout=timeout)

    return _send


def _extract_response_payload(response: Any) -> tuple[int, str, Any]:
    status_code = int(response.status_code)
    raw_text = getattr(response, "text", "") or ""
    parsed_json = None
    try:
        parsed_json = response.json()
    except Exception:
        parsed_json = None
    return status_code, raw_text, parsed_json


def run_bfla_test(
    candidate: BFLACandidate,
    tested_user: str,
    tested_role: UserRole,
    sender: Optional[Callable[[str, str, str], Any]] = None,
    session_manager: Any = None,
    path_values: Optional[dict[str, Any]] = None,
    safe_mode: bool = True,
    allowed_destructive_ids: Optional[set[str]] = None,
    admin_user: Optional[str] = None,
) -> BFLAResult:
    """
    Tek bir BFLA adayini belirtilen kullanici/rol ile calistirir ve analiz eder.
    """
    if sender is None:
        if session_manager is None:
            raise ValueError("sender veya session_manager parametrelerinden biri verilmelidir.")
        sender = build_session_sender(session_manager)

    resolved_path, used_only_sentinels = resolve_candidate_path(
        candidate.path,
        path_values=path_values,
        use_sentinel_defaults=safe_mode,
    )

    # safe_mode korumasi: yikici metotlarda sadece sentinel veya izinli test ID'leri calisir
    if candidate.is_destructive and safe_mode:
        allowed = {str(x) for x in (allowed_destructive_ids or set())}
        provided_vals = {str(v) for v in (path_values or {}).values() if v is not None}

        if provided_vals and not used_only_sentinels:
            disallowed = provided_vals - allowed - {DEFAULT_NUMERIC_SENTINEL, DEFAULT_STRING_SENTINEL}
            if disallowed:
                return BFLAResult(
                    candidate=candidate,
                    tested_user=tested_user,
                    tested_role=tested_role,
                    status_code=0,
                    verdict="NEEDS_REVIEW",
                    reason=(
                        f"safe_mode aktif: izin verilmeyen kaynak ID'si ({sorted(disallowed)}) "
                        f"uzerinde yikici {candidate.method} istegi engellendi."
                    ),
                )

    # Opsiyonel admin referans (baseline) istegi (sadece yikici olmayan veya izinli durumlarda)
    admin_baseline_json = None
    if admin_user and not candidate.is_destructive:
        admin_resp = sender(candidate.method, resolved_path, admin_user)
        admin_status, _, admin_json = _extract_response_payload(admin_resp)
        if 200 <= admin_status < 300:
            admin_baseline_json = admin_json

    response = sender(candidate.method, resolved_path, tested_user)
    status_code, raw_text, parsed_json = _extract_response_payload(response)

    return analyze_bfla_response(
        candidate=candidate,
        tested_user=tested_user,
        tested_role=tested_role,
        status_code=status_code,
        raw_text=raw_text,
        parsed_json=parsed_json,
        admin_baseline_json=admin_baseline_json,
    )


def run_bfla_suite(
    candidates: Sequence[BFLACandidate],
    actors: Sequence[tuple[str, UserRole]],
    sender: Optional[Callable[[str, str, str], Any]] = None,
    session_manager: Any = None,
    path_values: Optional[dict[str, Any]] = None,
    safe_mode: bool = True,
    allowed_destructive_ids: Optional[set[str]] = None,
    admin_user: Optional[str] = None,
) -> list[BFLAResult]:
    """
    Tum BFLA adaylarini verilen dusuk yetkili aktor listesi uzerinden kosturur.
    """
    if sender is None and session_manager is not None:
        sender = build_session_sender(session_manager)

    results: list[BFLAResult] = []
    for candidate in candidates:
        for user_key, role in actors:
            result = run_bfla_test(
                candidate=candidate,
                tested_user=user_key,
                tested_role=role,
                sender=sender,
                path_values=path_values,
                safe_mode=safe_mode,
                allowed_destructive_ids=allowed_destructive_ids,
                admin_user=admin_user,
            )
            results.append(result)
    return results
