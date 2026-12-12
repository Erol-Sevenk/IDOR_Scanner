from scanner.models import Endpoint
from scanner.core.bfla_models import BFLACandidate, UserRole
from scanner.core.endpoint_classifier import generate_bfla_candidates
from scanner.core.bfla_analyzer import analyze_bfla_response
from scanner.core.vertical_bfla import run_bfla_test, run_bfla_suite


class FakeHTTPResponse:
    def __init__(self, status_code: int, text: str = "", json_data=None):
        self.status_code = status_code
        self.text = text
        self._json_data = json_data

    def json(self):
        if self._json_data is None:
            raise ValueError("Not JSON")
        return self._json_data


def test_classifier_generates_privilege_downgrade_and_path_swap():
    endpoints = [
        Endpoint(path="/users/v1/_debug", method="GET", source="vampi"),
        Endpoint(path="/identity/api/v2/user/videos/{id}", method="DELETE", source="crapi"),
    ]
    candidates = generate_bfla_candidates(endpoints)
    paths_and_vectors = {(c.path, c.method, c.vector) for c in candidates}

    assert ("/users/v1/_debug", "GET", "privilege_downgrade") in paths_and_vectors
    assert ("/identity/api/v2/user/videos/{id}", "DELETE", "privilege_downgrade") in paths_and_vectors
    assert ("/identity/api/v2/admin/videos/{id}", "DELETE", "path_swapping") in paths_and_vectors


def test_classifier_method_tampering_option():
    endpoints = [Endpoint(path="/users/v1/{username}", method="GET", source="vampi")]
    candidates = generate_bfla_candidates(endpoints, include_method_tampering=True)
    tampered = {(c.method, c.vector) for c in candidates if c.vector == "method_tampering"}
    assert ("DELETE", "method_tampering") in tampered
    assert ("PUT", "method_tampering") in tampered


def test_analyzer_vampi_debug_anonymous_confirms_bfla():
    candidate = BFLACandidate(path="/users/v1/_debug", method="GET", vector="privilege_downgrade")
    payload = {
        "users": [
            {"username": "name1", "email": "mail1@mail.com", "password": "pass1", "admin": False},
            {"username": "admin", "email": "admin@mail.com", "password": "secret", "admin": True},
        ]
    }
    result = analyze_bfla_response(
        candidate=candidate,
        tested_user="anonymous",
        tested_role=UserRole.ANONYMOUS,
        status_code=200,
        parsed_json=payload,
    )
    assert result.verdict == "BFLA_CONFIRMED"
    assert len(result.sensitive_fields) > 0


def test_analyzer_vampi_401_is_likely_safe():
    candidate = BFLACandidate(
        path="/users/v1/{username}", method="DELETE", vector="privilege_downgrade", is_destructive=True
    )
    result = analyze_bfla_response(
        candidate=candidate,
        tested_user="userA",
        tested_role=UserRole.USER,
        status_code=401,
        raw_text='{"status": "fail", "message": "Only Admins may delete users!"}',
    )
    assert result.verdict == "LIKELY_SAFE"


def test_analyzer_soft_deny_on_http_200_json_and_plain_text():
    candidate = BFLACandidate(path="/admin/panel", method="GET", vector="privilege_downgrade")

    res_json = analyze_bfla_response(
        candidate=candidate,
        tested_user="userA",
        tested_role=UserRole.USER,
        status_code=200,
        raw_text='{"error": "Only Admins can view this resource"}',
    )
    assert res_json.verdict == "LIKELY_SAFE"
    assert res_json.soft_deny_detected is True

    res_plain = analyze_bfla_response(
        candidate=candidate,
        tested_user="anonymous",
        tested_role=UserRole.ANONYMOUS,
        status_code=200,
        raw_text="CRAPIResponse(message=Invalid Token, status=401)",
    )
    assert res_plain.verdict == "LIKELY_SAFE"
    assert res_plain.soft_deny_detected is True


def test_analyzer_crapi_admin_business_404_needs_review():
    candidate = BFLACandidate(
        path="/identity/api/v2/admin/videos/999999",
        method="DELETE",
        vector="path_swapping",
        is_destructive=True,
    )
    result = analyze_bfla_response(
        candidate=candidate,
        tested_user="userA",
        tested_role=UserRole.USER,
        status_code=404,
        raw_text='{"message": "Sorry, Didn\'t get any profile video name for the user.", "status": 404}',
    )
    assert result.verdict == "NEEDS_REVIEW"


def test_analyzer_baseline_similarity_confirms_bfla():
    candidate = BFLACandidate(path="/admin/settings", method="GET", vector="privilege_downgrade")
    baseline = {"feature_flags": {"beta": True}, "retention_days": 30}
    user_resp = {"feature_flags": {"beta": True}, "retention_days": 30}

    result = analyze_bfla_response(
        candidate=candidate,
        tested_user="userA",
        tested_role=UserRole.USER,
        status_code=200,
        parsed_json=user_resp,
        admin_baseline_json=baseline,
    )
    assert result.verdict == "BFLA_CONFIRMED"
    assert result.baseline_similarity == 1.0


def test_vertical_bfla_safe_mode_blocks_disallowed_real_id():
    called = False

    def fake_sender(method, path, user_key):
        nonlocal called
        called = True
        return FakeHTTPResponse(200, '{"status": "deleted"}', {"status": "deleted"})

    candidate = BFLACandidate(
        path="/identity/api/v2/admin/videos/{id}",
        method="DELETE",
        vector="path_swapping",
        is_destructive=True,
    )
    result = run_bfla_test(
        candidate=candidate,
        tested_user="userA",
        tested_role=UserRole.USER,
        sender=fake_sender,
        path_values={"id": "42"},
        safe_mode=True,
        allowed_destructive_ids={"77"},
    )
    assert called is False
    assert result.status_code == 0
    assert result.verdict == "NEEDS_REVIEW"


def test_vertical_bfla_safe_mode_uses_sentinel_when_no_id_given():
    captured = {}

    def fake_sender(method, path, user_key):
        captured["path"] = path
        return FakeHTTPResponse(404, '{"message": "not found"}', {"message": "not found"})

    candidate = BFLACandidate(
        path="/identity/api/v2/admin/videos/{id}",
        method="DELETE",
        vector="path_swapping",
        is_destructive=True,
    )
    result = run_bfla_test(
        candidate=candidate,
        tested_user="userA",
        tested_role=UserRole.USER,
        sender=fake_sender,
        safe_mode=True,
    )
    assert captured["path"] == "/identity/api/v2/admin/videos/999999"
    assert result.verdict == "NEEDS_REVIEW"


def test_vertical_bfla_with_admin_baseline_and_suite():
    def fake_sender(method, path, user_key):
        if user_key == "anonymous":
            return FakeHTTPResponse(401, "Unauthorized")
        return FakeHTTPResponse(200, '{"mode": "prod", "debug": true}', {"mode": "prod", "debug": True})

    candidate = BFLACandidate(path="/admin/config", method="GET", vector="privilege_downgrade")
    results = run_bfla_suite(
        candidates=[candidate],
        actors=[("anonymous", UserRole.ANONYMOUS), ("userA", UserRole.USER)],
        sender=fake_sender,
        admin_user="adminUser",
    )
    assert len(results) == 2
    assert results[0].verdict == "LIKELY_SAFE"
    assert results[1].verdict == "BFLA_CONFIRMED"
    assert results[1].baseline_similarity == 1.0
