"""Configuration comes from the environment only: no config files, no secrets in git."""

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    database_url: str
    admin_token: str
    payment_max_cents: int
    seed_demo: bool


def get_settings() -> Settings:
    return Settings(
        database_url=os.environ.get("DATABASE_URL", "sqlite:///./store.db"),
        admin_token=os.environ.get("ADMIN_TOKEN", "dev-admin-token"),
        payment_max_cents=int(os.environ.get("PAYMENT_MAX_CENTS", "500000")),
        seed_demo=os.environ.get("SEED_DEMO", "0") == "1",
    )
