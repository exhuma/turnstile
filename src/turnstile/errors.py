"""
The errors the library raises for its callers.
"""


class TurnstileError(Exception):
    """
    Base class. The message is safe to show to the user.
    """


class UnauthorizedError(TurnstileError):
    """
    The request does not prove who sends it.
    """


class UnavailableError(TurnstileError):
    """
    Another server is needed for this and does not answer.
    """


class NotFoundError(TurnstileError):
    """
    The object does not exist, or the user must not know that it does.
    """


class ForbiddenError(TurnstileError):
    """
    The user can see the object but may not do this with it.
    """


class NoAccessError(ForbiddenError):
    """
    The user is known to the provider but may not use the application.
    """


class CrossSiteError(ForbiddenError):
    """
    The request may come from another website that the user has open.
    """


class ConflictError(TurnstileError):
    """
    The change contradicts the stored state, such as a name in use.
    """


class InvalidError(TurnstileError):
    """
    A value breaks a rule, whatever the stored state is.
    """
