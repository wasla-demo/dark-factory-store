import os
from contextlib import asynccontextmanager

from fastapi import FastAPI

from . import __version__
from .db import init_db
from .routers import admin, cart, orders, products
from .seed import seed_if_requested


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    seed_if_requested()
    yield


app = FastAPI(
    title="Dark Factory Store",
    version=__version__,
    description="A deliberately small store: products, cart, one checkout, one payment method.",
    lifespan=lifespan,
)

app.include_router(products.router)
app.include_router(cart.router)
app.include_router(orders.router)
app.include_router(admin.router)


@app.get("/health", tags=["meta"])
def health() -> dict[str, str]:
    # Prefer the commit baked into the image at build time (APP_COMMIT) so
    # digest deployments are verifiable even when a platform injects
    # SOURCE_COMMIT=HEAD; fall back to SOURCE_COMMIT for git-built deploys.
    return {
        "status": "ok",
        "version": __version__,
        "commit": os.environ.get("APP_COMMIT") or os.environ.get("SOURCE_COMMIT") or "unknown",
    }
