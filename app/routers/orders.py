from fastapi import APIRouter, Depends, Header, HTTPException
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import CartItem, Order, OrderItem, Product
from ..payment import charge
from ..schemas import CheckoutIn, OrderItemOut, OrderOut
from .cart import DEFAULT_CART

router = APIRouter(prefix="/orders", tags=["orders"])


def cart_id_header(x_cart_id: str = Header(default=DEFAULT_CART)) -> str:
    return x_cart_id or DEFAULT_CART


def to_out(order: Order) -> OrderOut:
    return OrderOut(
        id=order.id,
        status=order.status,
        total_cents=order.total_cents,
        payment_reference=order.payment_reference,
        failure_reason=order.failure_reason,
        items=[
            OrderItemOut(
                product_id=i.product_id,
                sku=i.sku,
                name=i.name,
                unit_price_cents=i.unit_price_cents,
                quantity=i.quantity,
            )
            for i in order.items
        ],
    )


@router.post("/checkout", response_model=OrderOut)
def checkout(
    payload: CheckoutIn,
    cart_id: str = Depends(cart_id_header),
    db: Session = Depends(get_db),
) -> OrderOut:
    items = list(db.scalars(select(CartItem).where(CartItem.cart_id == cart_id)))
    if not items:
        raise HTTPException(status_code=400, detail="cart is empty")

    products: dict[int, Product] = {}
    for item in items:
        product = db.get(Product, item.product_id)
        if product is None:
            raise HTTPException(status_code=409, detail=f"product {item.product_id} is gone")
        if item.quantity > product.stock:
            raise HTTPException(
                status_code=409,
                detail=(
                    f"not enough stock for {product.sku}: "
                    f"asked {item.quantity}, have {product.stock}"
                ),
            )
        products[item.product_id] = product

    total = sum(products[i.product_id].price_cents * i.quantity for i in items)

    order = Order(cart_id=cart_id, status="pending", total_cents=total)
    for item in items:
        product = products[item.product_id]
        order.items.append(
            OrderItem(
                product_id=product.id,
                sku=product.sku,
                name=product.name,
                unit_price_cents=product.price_cents,
                quantity=item.quantity,
            )
        )
    db.add(order)
    db.flush()

    result = charge(total, payload.card_token)
    if not result.approved:
        order.status = "declined"
        order.failure_reason = result.reason
        db.commit()
        db.refresh(order)
        raise HTTPException(status_code=402, detail={"reason": result.reason, "order_id": order.id})

    for item in items:
        product = products[item.product_id]
        product.stock -= item.quantity

    order.status = "paid"
    order.payment_reference = result.reference
    db.execute(delete(CartItem).where(CartItem.cart_id == cart_id))
    db.commit()
    db.refresh(order)
    return to_out(order)


@router.get("/{order_id}", response_model=OrderOut)
def get_order(order_id: int, db: Session = Depends(get_db)) -> OrderOut:
    order = db.get(Order, order_id)
    if order is None:
        raise HTTPException(status_code=404, detail="order not found")
    return to_out(order)
