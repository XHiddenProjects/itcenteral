"""Exception types whose messages are written for end users and are safe to return in API responses."""


class UserError(ValueError):
    """Validation problem with a deliberately user-facing message (HTTP 400)."""
