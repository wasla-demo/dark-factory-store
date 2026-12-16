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
    # Coolify injects the commit it built into the container. Without it there is
    # no way to tell whether the process answering this request is the commit the
    # gate approved, so it is reported here and never guessed.
    return {
        "status": "ok",
        "version": __version__,
        "commit": os.environ.get("SOURCE_COMMIT") or "unknown",
    }
