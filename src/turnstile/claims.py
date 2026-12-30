"""
Turn the claims of a provider's token into a user.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from turnstile.errors import NoAccessError, UnauthorizedError
from turnstile.identity import Principal

#: They belong together: the second says what the first is worth.
_EMAIL = ("email", "email_verified")


@dataclass(frozen=True, slots=True, kw_only=True)
class ClaimNames:
    r"""
    Where a provider puts what the application needs to know.

    *user_id* must be stable and unique. Each entry of *roles* is the way to a
    claim, with dots between the keys: ``realm_access.roles``. Write a dot that
    belongs to a key as ``\.``. All roles that are found count. Whoever has
    one of *admin_roles* runs the instance.

    With *required_roles*, only people who have one of them, or one of
    *admin_roles*, get into the application. Without, everybody whom the
    provider lets in does.

    Raise ValueError if a name or key is empty.
    """

    user_id: str = "sub"
    roles: tuple[str, ...] = ("roles",)
    admin_roles: frozenset[str] = frozenset()
    required_roles: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        """
        Find mistakes in the configuration at the start.
        """
        if not self.user_id:
            raise ValueError("the claim with the user's id has no name")
        for path in self.roles:
            if not all(_keys(path)):
                raise ValueError(f"the claim {path!r} has an empty key")

    def subject(self, claims: Mapping[str, Any]) -> str:
        """
        Return the id by which the provider knows the user.

        Raise UnauthorizedError if verified *claims* have no usable one.
        """
        subject = claims.get(self.user_id)
        if (
            not isinstance(subject, str)
            or not subject.isprintable()
            or not 0 < len(subject) <= 255
        ):
            raise UnauthorizedError(
                f"the token has no usable claim {self.user_id!r}"
            )
        return subject

    def user(self, claims: Mapping[str, Any], id_: str) -> Principal:
        """
        Return the user that verified *claims* describe, with our own *id_*.

        Raise UnauthorizedError if the provider's id is not usable.
        """
        subject = self.subject(claims)
        roles = self._roles(claims)
        email = _text(claims, "email")
        # Some providers write the answer as a text.
        verified = claims.get("email_verified", True) in (True, "true")
        return Principal(
            id=id_,
            display_name=_text(claims, "name")
            or _text(claims, "preferred_username")
            or email
            or subject[:200],
            roles=roles,
            is_admin=bool(roles & self.admin_roles),
            email=email if verified else "",
        )

    def admits(self, user: Principal) -> bool:
        """
        Tell whether the user may use the application at all.
        """
        # Not "is_admin": that is never set for the agents of an admin.
        return not self.required_roles or bool(
            user.roles & (self.required_roles | self.admin_roles)
        )

    def require_access(self, user: Principal) -> None:
        """
        Raise NoAccessError if the user may not use the application.
        """
        if not self.admits(user):
            raise NoAccessError(
                "your account may not use this application; ask the people "
                "who run it for access"
            )

    def _roles(self, claims: Mapping[str, Any]) -> frozenset[str]:
        found: set[str] = set()
        for path in self.roles:
            value: Any = claims
            for key in _keys(path):
                value = value.get(key) if isinstance(value, Mapping) else None
            names = value if isinstance(value, list) else [value]
            found.update(n for n in names if isinstance(n, str) and n)
        return frozenset(found)


def with_names(
    claims: Mapping[str, Any], other: Mapping[str, Any]
) -> dict[str, Any]:
    """
    Fill in the name and the address from *other* where *claims* have none.

    Many providers put them only into the ID token.
    """
    filled = dict(claims)
    for group in (("name",), ("preferred_username",), _EMAIL):
        if group[0] not in claims:
            filled |= {name: other[name] for name in group if name in other}
    if (
        "email_verified" not in filled
        and "email_verified" in other
        and other.get("email") == filled.get("email")
    ):
        filled["email_verified"] = other["email_verified"]
    return filled


def agent_name(claims: Mapping[str, Any]) -> str:
    """
    Return the client that got the token, as the provider knows it.
    """
    return (
        _text(claims, "azp") or _text(claims, "client_id") or "unknown client"
    )


def _keys(path: str) -> list[str]:
    return [key.replace("\\.", ".") for key in re.split(r"(?<!\\)\.", path)]


def _text(claims: Mapping[str, Any], name: str) -> str:
    """
    Return a claim in a form that can be shown, logged and stored.
    """
    value = claims.get(name)
    if not isinstance(value, str):
        return ""
    return "".join(c for c in value if c.isprintable()).strip()[:200]
