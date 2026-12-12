from scanner.models import Endpoint
from scanner.core.horizontal_bola import run_horizontal_bola_test


class FakeResponse:
    def __init__(self, status_code: int, json_data=None, raise_json_error: bool = False):
        self.status_code = status_code
        self._json_data = json_data
        self._raise_json_error = raise_json_error

    def json(self):
        if self._raise_json_error:
            raise ValueError("Invalid JSON")
        return self._json_data


class FakeReplayer:
    def __init__(self, response: FakeResponse):
        self._response = response

    def send_as_user(self, endpoint, user_key, path_values=None, query_values=None):
        return self._response


def test_unauthorized_status_returns_likely_safe():
    endpoint = Endpoint(path="/users/v1/{username}", method="DELETE", source="test")
    replayer = FakeReplayer(FakeResponse(status_code=401))

    result = run_horizontal_bola_test(
        replayer=replayer,
        endpoint=endpoint,
        owner_user="userA",
        attacker_user="userB",
        attacker_known_values={"userb@test.com"},
        victim_known_values={"usera@test.com"},
        path_values={"username": "userA"},
    )
    assert result.verdict == "LIKELY_SAFE"
    assert result.status_code == 401


def test_non_json_200_returns_needs_review():
    endpoint = Endpoint(path="/users/v1/{username}", method="GET", source="test")
    replayer = FakeReplayer(FakeResponse(status_code=200, raise_json_error=True))

    result = run_horizontal_bola_test(
        replayer=replayer,
        endpoint=endpoint,
        owner_user="userA",
        attacker_user="userB",
        attacker_known_values={"userb@test.com"},
        victim_known_values={"usera@test.com"},
    )
    assert result.verdict == "NEEDS_REVIEW"


def test_200_with_victim_data_confirms_bola():
    endpoint = Endpoint(path="/users/v1/{username}", method="GET", source="test")
    replayer = FakeReplayer(
        FakeResponse(status_code=200, json_data={"username": "userA", "email": "usera@test.com"})
    )

    result = run_horizontal_bola_test(
        replayer=replayer,
        endpoint=endpoint,
        owner_user="userA",
        attacker_user="userB",
        attacker_known_values={"userb@test.com"},
        victim_known_values={"usera@test.com"},
    )
    assert result.verdict == "BOLA_CONFIRMED"
    assert "email" in result.sensitive_fields
