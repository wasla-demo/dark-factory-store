"""Demo data, only when SEED_DEMO=1 and the catalog is empty."""

from sqlalchemy import func, select

from .db import SessionLocal
from .models import Product
from .settings import get_settings

DEMO_PRODUCTS = [
    {"sku": "TEA-01", "name": "Black tea, 100g", "price_cents": 250, "stock": 40},
    {"sku": "MUG-01", "name": "Enamel mug", "price_cents": 900, "stock": 12},
    {"sku": "SOAP-01", "name": "Olive oil soap", "price_cents": 400, "stock": 25},
]


def seed_if_requested() -> None:
    if not get_settings().seed_demo:
        return
    with SessionLocal() as db:
        count = db.scalar(select(func.count()).select_from(Product)) or 0
        if count:
            return
        for row in DEMO_PRODUCTS:
            db.add(Product(**row))
        db.commit()
