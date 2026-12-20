"""Centralized configuration management for GhostTrace."""

from pathlib import Path
from typing import Optional
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Application settings loaded from environment variables and defaults."""

    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Paths
    base_dir: Path = BASE_DIR
    data_dir: Path = BASE_DIR / "data"
    raw_dir: Path = BASE_DIR / "data" / "raw"
    processed_dir: Path = BASE_DIR / "data" / "processed"
    generated_dir: Path = BASE_DIR / "data" / "generated"
    exports_dir: Path = BASE_DIR / "data" / "exports"
    results_dir: Path = BASE_DIR / "data" / "results"
    models_dir: Path = BASE_DIR / "models"
    rules_path: Path = BASE_DIR / "config" / "detection_rules.yaml"

    # Database
    ghosttrace_db_path: str = Field(default=str(BASE_DIR / "data" / "ghosttrace.db"))

    # GhostTrace Live (network monitoring).
    # Leave GHOSTTRACE_LIVE_ROOT empty to use the bundled portable engines in vendor/ghosttrace_live.
    # Capture stays off unless the mode is exactly "authorized" (not implemented in this build).
    ghosttrace_live_root: str = Field(default="")
    live_captures_dir: Optional[str] = Field(default=None)
    live_capture_mode: str = Field(default="disabled")
    live_allowed_interfaces: str = Field(default="")

    # Logging
    ghosttrace_log_level: str = Field(default="INFO")

    # Optional LLM
    openai_api_key: Optional[str] = Field(default=None)
    openai_model: str = Field(default="gpt-4o-mini")
    openai_base_url: Optional[str] = Field(default=None)

    # Detection & Scoring Defaults
    isolation_forest_contamination: float = 0.05
    temporal_window_minutes: int = 60
    weight_graph: float = 0.40
    weight_anomaly: float = 0.35
    weight_temporal: float = 0.25

    def ensure_directories(self) -> None:
        """Create required data and model directories if they do not exist."""
        for d in [
            self.data_dir,
            self.raw_dir,
            self.processed_dir,
            self.generated_dir,
            self.exports_dir,
            self.results_dir,
            self.models_dir,
            self.data_dir / "live_sessions",
        ]:
            d.mkdir(parents=True, exist_ok=True)


settings = Settings()
settings.ensure_directories()
