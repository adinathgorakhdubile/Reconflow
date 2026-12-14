"""Typed exception hierarchy for ReconFlow."""


class ReconFlowError(Exception):
    """Base exception for all ReconFlow errors."""


class ConfigurationError(ReconFlowError):
    """Raised when configuration files are missing, malformed, or fail schema validation."""


class ValidationError(ReconFlowError):
    """Raised when input data (hostname, IP, URL, port, parameter) is invalid."""


class ScopeViolationError(ReconFlowError):
    """Raised when an operation targets an unauthorized, excluded, or ambiguous asset."""


class PathTraversalError(ReconFlowError):
    """Raised when a file or output path attempts to escape an authorized base directory."""


class ToolMissingError(ReconFlowError):
    """Raised when a required external tool binary is not found or fails identity check."""


class ToolExecutionError(ReconFlowError):
    """Raised when an external tool fails, times out, or produces invalid output."""


class StopConditionError(ReconFlowError):
    """Raised when execution must halt due to rate limiting, instability, or cancellation."""


class DatabaseError(ReconFlowError):
    """Raised when SQLite initialization, corruption checks, or transactions fail."""

