from fastapi import APIRouter, Depends, Header, HTTPException, status
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import CartItem, Product
from ..schemas import CartItemIn, CartLine, CartOut

router = APIRouter(prefix="/cart", tags=["cart"])

DEFAULT_CART = "default"


def cart_id_header(x_cart_id: str = Header(default=DEFAULT_CART)) -> str:
    return x_cart_id or DEFAULT_CART


def build_cart(db: Session, cart_id: str) -> CartOut:
    items = list(
        db.scalars(
            select(CartItem).where(CartItem.cart_id == cart_id).order_by(CartItem.product_id)
        )
    )
    lines = [
        CartLine(
            product_id=item.product.id,
            sku=item.product.sku,
            name=item.product.name,
            unit_price_cents=item.product.price_cents,
            quantity=item.quantity,
            line_total_cents=item.product.price_cents * item.quantity,
        )
        for item in items
    ]
    return CartOut(
        cart_id=cart_id,
        items=lines,
        total_cents=sum(line.line_total_cents for line in lines),
    )


@router.get("", response_model=CartOut)
def read_cart(cart_id: str = Depends(cart_id_header), db: Session = Depends(get_db)) -> CartOut:
    return build_cart(db, cart_id)


@router.post("/items", response_model=CartOut, status_code=status.HTTP_201_CREATED)
def add_item(
    payload: CartItemIn,
    cart_id: str = Depends(cart_id_header),
    db: Session = Depends(get_db),
) -> CartOut:
    product = db.get(Product, payload.product_id)
    if product is None:
        raise HTTPException(status_code=404, detail="product not found")

    item = db.scalar(
        select(CartItem).where(
            CartItem.cart_id == cart_id, CartItem.product_id == payload.product_id
        )
    )
    if item is None:
        db.add(CartItem(cart_id=cart_id, product_id=payload.product_id, quantity=payload.quantity))
    else:
        item.quantity += payload.quantity
    db.commit()
    return build_cart(db, cart_id)


@router.delete("/items/{product_id}", response_model=CartOut)
def remove_item(
    product_id: int,
    cart_id: str = Depends(cart_id_header),
    db: Session = Depends(get_db),
) -> CartOut:
    db.execute(
        delete(CartItem).where(CartItem.cart_id == cart_id, CartItem.product_id == product_id)
    )
    db.commit()
    return build_cart(db, cart_id)
