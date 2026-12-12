from scanner.core.sensitive_fields import is_sensitive_field, extract_sensitive_values


def test_is_sensitive_field_matches():
    assert is_sensitive_field("email") is True
    assert is_sensitive_field("USER_EMAIL") is True
    assert is_sensitive_field("vin") is True
    assert is_sensitive_field("password_hash") is True


def test_is_sensitive_field_non_sensitive():
    assert is_sensitive_field("status") is False
    assert is_sensitive_field("created_at") is False
    assert is_sensitive_field("problem_details") is False


def test_extract_nested_crapi_response():
    sample = {
        "id": 6,
        "vehicle": {
            "id": 102,
            "vin": "PN38331F5W59GL656",
            "owner": {"email": "user_tamir@test.com", "number": "2222222222"},
        },
        "problem_details": "brake issue",
    }
    result = extract_sensitive_values(sample)
    assert result == {
        "vehicle.vin": "PN38331F5W59GL656",
        "vehicle.owner.email": "user_tamir@test.com",
        "vehicle.owner.number": "2222222222",
    }


def test_extract_from_list_and_empty():
    data = {"users": [{"email": "a@test.com"}, {"email": "b@test.com"}]}
    assert extract_sensitive_values(data) == {
        "users[0].email": "a@test.com",
        "users[1].email": "b@test.com",
    }
    assert extract_sensitive_values({"status": "ok"}) == {}
