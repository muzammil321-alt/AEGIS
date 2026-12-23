"""AEGIS configuration — environment based, never requires an API key."""
import os
from dataclasses import dataclass


def _bool(v, default=False):
    if v is None:
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


@dataclass
class Config:
    demo_mode: bool = True
    llm_provider: str = "none"
    llm_api_key_present: bool = False
    db_path: str = "aegis.db"
    seed: int = 42
    host: str = "127.0.0.1"
    port: int = 8000


def load_config():
    provider = os.environ.get("AEGIS_LLM_PROVIDER", "none")
    key = os.environ.get("AEGIS_LLM_API_KEY", "") or os.environ.get("OPENAI_API_KEY", "") or os.environ.get("GROQ_API_KEY", "")
    # Demo mode is ON when explicitly set, or whenever no LLM key exists.
    demo = _bool(os.environ.get("AEGIS_DEMO_MODE"), default=False) or not key
    return Config(
        demo_mode=demo,
        llm_provider=provider if key else "none",
        llm_api_key_present=bool(key),
        db_path=os.environ.get("AEGIS_DB_PATH", "aegis.db"),
        seed=int(os.environ.get("AEGIS_SEED", "42")),
        host=os.environ.get("AEGIS_HOST", "127.0.0.1"),
        port=int(os.environ.get("AEGIS_PORT", "8000")),
    )
