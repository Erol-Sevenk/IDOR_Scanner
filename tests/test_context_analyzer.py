from scanner.core.context_analyzer import analyze_response_context


def test_bola_confirmed_vampi():
    body = {"username": "userA", "email": "usera@test.com"}
    result = analyze_response_context(
        response_body=body,
        attacker_known_values={"userB", "userb@test.com"},
        victim_known_values={"userA", "usera@test.com"},
    )
    assert result.verdict == "BOLA_CONFIRMED"
    assert result.belongs_to_victim is True
    assert result.belongs_to_attacker is False


def test_bola_confirmed_nested_crapi():
    body = {"id": 6, "vehicle": {"owner": {"email": "tamirci@test.com"}}}
    result = analyze_response_context(
        response_body=body,
        attacker_known_values={"usera@test.com"},
        victim_known_values={"tamirci@test.com"},
    )
    assert result.verdict == "BOLA_CONFIRMED"


def test_likely_safe_when_accessing_own_data():
    body = {"username": "userA", "email": "usera@test.com"}
    result = analyze_response_context(
        response_body=body,
        attacker_known_values={"userA", "usera@test.com"},
        victim_known_values={"userA", "usera@test.com"},
    )
    assert result.verdict == "LIKELY_SAFE"
    assert result.belongs_to_attacker is True


def test_likely_safe_when_no_sensitive_fields():
    body = {"status": "ok", "count": 42}
    result = analyze_response_context(
        response_body=body,
        attacker_known_values={"userb@test.com"},
        victim_known_values={"usera@test.com"},
    )
    assert result.verdict == "LIKELY_SAFE"
    assert result.sensitive_fields_found == {}


def test_needs_review_when_unknown_sensitive_data():
    body = {"email": "bilinmeyen@test.com"}
    result = analyze_response_context(
        response_body=body,
        attacker_known_values={"userb@test.com"},
        victim_known_values={"usera@test.com"},
    )
    assert result.verdict == "NEEDS_REVIEW"
    assert result.belongs_to_attacker is False
    assert result.belongs_to_victim is False
