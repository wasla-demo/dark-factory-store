from fastapi import APIRouter, Depends, Header, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import Product
from ..schemas import ProductIn, ProductOut, StockIn
from ..settings import get_settings

router = APIRouter(prefix="/admin", tags=["admin"])


def require_admin(x_admin_token: str = Header(default="")) -> None:
    if x_admin_token != get_settings().admin_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="admin token required")


@router.post(
    "/products", response_model=ProductOut, status_code=201, dependencies=[Depends(require_admin)]
)
def create_product(payload: ProductIn, db: Session = Depends(get_db)) -> Product:
    exists = db.scalar(select(Product).where(Product.sku == payload.sku))
    if exists is not None:
        raise HTTPException(status_code=409, detail="sku already exists")
    product = Product(**payload.model_dump())
    db.add(product)
    db.commit()
    db.refresh(product)
    return product


@router.patch(
    "/products/{product_id}/stock",
    response_model=ProductOut,
    dependencies=[Depends(require_admin)],
)
def set_stock(product_id: int, payload: StockIn, db: Session = Depends(get_db)) -> Product:
    product = db.get(Product, product_id)
    if product is None:
        raise HTTPException(status_code=404, detail="product not found")
    product.stock = payload.stock
    db.commit()
    db.refresh(product)
    return product
