"""
Configuration and settings for the APK Security MCP Server.
"""

import os
from pathlib import Path

from pydantic import BaseModel, Field


class Config(BaseModel):
    """Server configuration."""

    # Server settings
    host: str = Field(default="127.0.0.1", description="Server host")
    port: int = Field(default=8000, description="Server port")
    log_level: str = Field(default="INFO", description="Logging level")

    # Tool paths (auto-detected if not set)
    jadx_path: str | None = Field(default=None, description="Path to jadx binary")
    apktool_path: str | None = Field(default=None, description="Path to apktool binary")
    zipalign_path: str | None = Field(default=None, description="Path to zipalign binary")
    apksigner_path: str | None = Field(default=None, description="Path to apksigner binary")
    keytool_path: str | None = Field(default=None, description="Path to keytool binary")

    # Analysis settings
    max_apk_size_mb: int = Field(default=500, description="Maximum APK file size in MB")
    temp_dir: str = Field(
        default="/tmp/apk_analysis", description="Temporary directory for analysis"
    )
    enable_deep_scan: bool = Field(default=True, description="Enable deep scanning mode")
    max_workers: int = Field(default=4, description="Maximum number of worker threads")

    # Security patterns
    secret_patterns: list = Field(
        default_factory=lambda: [
            r'(?i)(api[_-]?key|apikey)\s*[=:]\s*["\']?([a-zA-Z0-9_\-]{16,})["\']?',
            r'(?i)(password|passwd|pwd)\s*[=:]\s*["\']?([^\s"\']{4,})["\']?',
            r'(?i)(secret|token)\s*[=:]\s*["\']?([a-zA-Z0-9_\-]{16,})["\']?',
            r'(?i)(aws[_-]?access[_-]?key[_-]?id)\s*[=:]\s*["\']?([A-Z0-9]{16,})["\']?',
            r'(?i)(aws[_-]?secret[_-]?access[_-]?key)\s*[=:]\s*["\']?([a-zA-Z0-9/+=]{32,})["\']?',
            r'(?i)(private[_-]?key)\s*[=:]\s*["\']?([^\s"\']{16,})["\']?',
            r"SK-[a-zA-Z0-9]{32,}",  # OpenAI API keys
            r"ghp_[a-zA-Z0-9]{36}",  # GitHub personal access tokens
        ],
        description="Regex patterns for detecting hardcoded secrets",
    )

    # Dangerous permissions
    dangerous_permissions: list = Field(
        default_factory=lambda: [
            "android.permission.READ_SMS",
            "android.permission.SEND_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.READ_CONTACTS",
            "android.permission.WRITE_CONTACTS",
            "android.permission.READ_CALL_LOG",
            "android.permission.WRITE_CALL_LOG",
            "android.permission.CALL_PHONE",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.CAMERA",
            "android.permission.RECORD_AUDIO",
            "android.permission.READ_EXTERNAL_STORAGE",
            "android.permission.WRITE_EXTERNAL_STORAGE",
            "android.permission.READ_PHONE_STATE",
            "android.permission.PROCESS_OUTGOING_CALLS",
            "android.permission.SYSTEM_ALERT_WINDOW",
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.BIND_DEVICE_ADMIN",
        ],
        description="List of dangerous Android permissions",
    )

    model_config = {
        "env_prefix": "",
        "case_sensitive": False,
    }

    @classmethod
    def from_env(cls) -> "Config":
        """Load configuration from environment variables."""
        return cls(
            host=os.getenv("MCP_HOST", "127.0.0.1"),
            port=int(os.getenv("MCP_PORT", "8000")),
            log_level=os.getenv("LOG_LEVEL", "INFO"),
            jadx_path=os.getenv("JADX_PATH") or None,
            apktool_path=os.getenv("APKTOOL_PATH") or None,
            zipalign_path=os.getenv("ZIPALIGN_PATH") or None,
            apksigner_path=os.getenv("APKSIGNER_PATH") or None,
            keytool_path=os.getenv("KEYTOOL_PATH") or None,
            max_apk_size_mb=int(os.getenv("MAX_APK_SIZE_MB", "500")),
            temp_dir=os.getenv("TEMP_DIR", "/tmp/apk_analysis"),
            enable_deep_scan=os.getenv("ENABLE_DEEP_SCAN", "true").lower() == "true",
            max_workers=int(os.getenv("MAX_WORKERS", "4")),
        )

    def ensure_dirs(self) -> None:
        """Ensure required directories exist."""
        Path(self.temp_dir).mkdir(parents=True, exist_ok=True)


# Global configuration instance
config = Config.from_env()
