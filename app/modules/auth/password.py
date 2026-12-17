from typing import Annotated

from pydantic import AfterValidator, Field

from app.common.security import BCRYPT_COST  # noqa: F401  (re-exported for callers that hash passwords)


def _strong(v: str) -> str:
    if len(v.encode()) > 72:
        raise ValueError("must be at most 72 bytes")
    if not (any(c.islower() for c in v if c.isascii()) and any(c.isupper() for c in v if c.isascii())
            and any(c.isdigit() for c in v if c.isascii())):
        raise ValueError("needs upper case, lower case and a digit")
    return v


# At least 12 characters, at most 72 bytes (bcrypt limit), with upper case, lower case and a digit.
StrongPassword = Annotated[str, Field(min_length=12), AfterValidator(_strong)]
