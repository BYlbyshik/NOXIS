from __future__ import annotations


class TgExportError(Exception):
    """Base exception for TgExport Core."""


class ConfigError(TgExportError):
    """Configuration is missing or invalid."""


class SessionError(TgExportError):
    """Telegram session cannot be used."""


class SessionLockedError(SessionError):
    """Telegram session is already locked by another process."""


class TelegramAuthError(SessionError):
    """Telegram authorization failed or session is not authorized."""


class ExportTargetError(TgExportError):
    """Export target is missing or invalid."""


class ExportCancelledError(TgExportError):
    """Export was cancelled by the user."""


class LegacyBackendError(TgExportError):
    """Legacy backend failed while the clean core API is still using the adapter."""
