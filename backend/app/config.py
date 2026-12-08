from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    gemini_api_key: str = ""
    gemini_model: str = "gemini-3.5-flash-lite"
    app_env: str = "simulated"
    database_path: str = str(BASE_DIR / "backend" / "data" / "aegisops.db")
    policy_version: str = "v2.4-strict"
    default_operator_name: str = "Alex Kim"
    default_operator_initials: str = "AK"


settings = Settings()
