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

    *subject* is the stable id from the identity provider, not a name that
    can change. *roles* are the provider's roles or groups. *is_admin* marks
    those who run the instance; what that allows is up to the application.
    *email* is empty if the provider says nothing or calls it unverified.
    """

    subject: str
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

    ``str()`` gives a text for logs that contains the user and the agent.
    """

    user: Principal
    in_person: bool
    agent: str = ""
    claims: Mapping[str, Any] = field(default_factory=dict, repr=False)

    def __str__(self) -> str:
        """
        Return for example ``Ann (1f3a) via laptop``.
        """
        text = f"{self.user.display_name} ({self.user.subject})"
        return f"{text} via {self.agent}" if self.agent else text


#: Everybody, in an application without sign-in. The id never changes, and
#: no account of an identity provider can have it.
FIXED_USER = Principal(
    subject="turnstile:fixed-user", display_name="Local user", is_admin=True
)
