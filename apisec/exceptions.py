"""Structured exceptions for the apisec toolkit."""


class ApiSecError(Exception):
    """Base class for expected framework failures."""


class ConfigError(ApiSecError):
    """Invalid configuration or missing required config."""


class PluginLoadError(ApiSecError):
    """Plugin package/module cannot be loaded safely."""


class SafetyStop(ApiSecError):
    """Automatic stop triggered by low-noise safety rules."""


class ScopeViolation(ApiSecError):
    """Requested network target is outside the declared authorization scope."""


class BudgetExceeded(ApiSecError):
    """Run request budget would be exceeded by the next network request."""


class TargetUnavailable(ApiSecError):
    """Target could not be reached within safe retry limits."""


class AssertionFailure(ApiSecError):
    """Reusable assertion failed in a way that should be logged."""
