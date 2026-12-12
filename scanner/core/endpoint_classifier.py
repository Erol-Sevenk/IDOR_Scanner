import re
from typing import Iterable
from scanner.core.bfla_models import BFLACandidate, UserRole

ADMIN_PATH_KEYWORDS = (
    "/admin",
    "/_debug",
    "/debug",
    "/internal",
    "/manage",
    "/config",
    "/metrics",
    "/system",
)

DESTRUCTIVE_METHODS = {"DELETE", "PUT", "PATCH"}

PATH_SWAP_RULES = (
    (r"/users(/|$)", r"/admins\1"),
    (r"/user(/|$)", r"/admin\1"),
    (r"/members(/|$)", r"/admins\1"),
    (r"/member(/|$)", r"/admin\1"),
)


def is_admin_or_internal_path(path: str) -> bool:
    lowered = path.lower()
    return any(keyword in lowered for keyword in ADMIN_PATH_KEYWORDS)


def is_destructive_method(method: str) -> bool:
    return method.upper() in DESTRUCTIVE_METHODS


def generate_path_swaps(path: str) -> list[str]:
    swapped_paths: list[str] = []
    for pattern, replacement in PATH_SWAP_RULES:
        candidate_path = re.sub(pattern, replacement, path, flags=re.IGNORECASE)
        if candidate_path != path and candidate_path not in swapped_paths:
            swapped_paths.append(candidate_path)
    return swapped_paths


def generate_bfla_candidates(
    endpoints: Iterable,
    include_method_tampering: bool = False,
) -> list[BFLACandidate]:
    """
    Endpoint nesnelerinden (path, method) BFLA test adaylari uretir.
    """
    candidates: list[BFLACandidate] = []
    seen: set[tuple[str, str, str]] = set()

    def _add(candidate: BFLACandidate) -> None:
        key = (candidate.method.upper(), candidate.path, candidate.vector)
        if key not in seen:
            seen.add(key)
            candidates.append(candidate)

    for ep in endpoints:
        path = ep.path
        method = ep.method.upper()
        destructive = is_destructive_method(method)

        # 1) Privilege Downgrade: admin/debug/internal yollar veya yikici metotlar
        if is_admin_or_internal_path(path) or destructive:
            _add(
                BFLACandidate(
                    path=path,
                    method=method,
                    vector="privilege_downgrade",
                    expected_min_role=UserRole.ADMIN,
                    source_path=path,
                    is_destructive=destructive,
                )
            )

        # 2) Path Swapping: /user/ -> /admin/ donusumu (orn. crAPI Challenge 7)
        for swapped in generate_path_swaps(path):
            _add(
                BFLACandidate(
                    path=swapped,
                    method=method,
                    vector="path_swapping",
                    expected_min_role=UserRole.ADMIN,
                    source_path=path,
                    is_destructive=destructive,
                )
            )

        # 3) Method Tampering (opsiyonel): GET uc noktalarina DELETE/PUT denemesi
        if include_method_tampering and method == "GET":
            for tampered_method in ("DELETE", "PUT"):
                _add(
                    BFLACandidate(
                        path=path,
                        method=tampered_method,
                        vector="method_tampering",
                        expected_min_role=UserRole.ADMIN,
                        source_path=path,
                        is_destructive=True,
                    )
                )

    return candidates
