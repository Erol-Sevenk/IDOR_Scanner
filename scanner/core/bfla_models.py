from enum import Enum
from typing import Literal, Optional
from pydantic import BaseModel, Field


class UserRole(str, Enum):
    ANONYMOUS = "anonymous"
    USER = "user"
    ADMIN = "admin"


ROLE_HIERARCHY: dict[UserRole, int] = {
    UserRole.ANONYMOUS: 0,
    UserRole.USER: 1,
    UserRole.ADMIN: 2,
}

BFLAVector = Literal["privilege_downgrade", "path_swapping", "method_tampering"]
BFLAVerdict = Literal["BFLA_CONFIRMED", "LIKELY_SAFE", "NEEDS_REVIEW"]


class BFLACandidate(BaseModel):
    path: str
    method: str
    vector: BFLAVector
    expected_min_role: UserRole = UserRole.ADMIN
    source_path: Optional[str] = None
    is_destructive: bool = False


class BFLAResult(BaseModel):
    candidate: BFLACandidate
    tested_user: str
    tested_role: UserRole
    status_code: int
    verdict: BFLAVerdict
    reason: str
    soft_deny_detected: bool = False
    sensitive_fields: dict[str, str] = Field(default_factory=dict)
    baseline_similarity: Optional[float] = None
