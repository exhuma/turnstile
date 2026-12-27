"""
Who sends a request.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True, kw_only=True)
class Principal:
    """
    A signed-in user.

    *id* never changes. The library gives it to them; it is not their id at
    the identity provider. *roles* are the provider's roles or groups.
    *is_admin* marks those who run the instance; what that allows is up to the
    application.
    *email* is empty if the provider says nothing or calls it unverified.
    """

    id: str
    display_name: str
    roles: frozenset[str] = frozenset()
    is_admin: bool = False
    email: str = ""


@dataclass(frozen=True, slots=True, kw_only=True)
class Caller:
    """
    A user, and whether they act themselves or through an agent.

    *in_person* is true only for a request from the browser of the user.
    *agent* names the program that acts for them, if it is known. *claims* are
    the verified claims of the provider; there are none for an agent token.
    """

    user: Principal
    in_person: bool
    agent: str = ""
    claims: Mapping[str, Any] = field(default_factory=dict, repr=False)

    @property
    def log_attributes(self) -> dict[str, str]:
        """
        Return who it is for logs and spans, without the name of a person.
        """
        found = {"user.id": self.user.id}
        if self.agent:
            found["turnstile.agent.name"] = self.agent
        return found


#: Everybody, in an application without sign-in. The id never changes, and
#: nobody who signs in can have it.
FIXED_USER = Principal(
    id="turnstile:fixed-user", display_name="Local user", is_admin=True
)
