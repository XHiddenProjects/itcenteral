"""Exception types whose messages are written for end users and are safe to show in API responses and task logs.

Anything that is *not* a PublicError (library exceptions, bugs) must never be echoed to a client: log it on the
server and show `public_message()` instead.
"""


class PublicError(Exception):
    """Base class for errors with a deliberately user-facing message."""


class UserError(ValueError, PublicError):
    """Validation problem with a user-facing message (HTTP 400)."""


def public_message(e: BaseException) -> str:
    return str(e) if isinstance(e, PublicError) else "Unexpected error (details are in the server log)"
