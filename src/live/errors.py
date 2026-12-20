"""Errors for the GhostTrace Live adapter. None of these start a capture."""


class LiveIntegrationError(Exception):
    """Base error for the Live adapter."""


class LiveEngineUnavailable(LiveIntegrationError):
    """The Live source tree or a required module is missing."""


class LivePathError(LiveIntegrationError):
    """A capture path failed validation."""


class LiveCaptureDenied(LiveIntegrationError):
    """Interface capture was refused. No socket was opened and no traffic was sent."""


class LiveDataError(LiveIntegrationError):
    """A capture could not be turned into usable events."""
