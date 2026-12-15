from pydantic import BaseModel, Field


class ProductIn(BaseModel):
    sku: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=200)
    price_cents: int = Field(ge=1)
    stock: int = Field(ge=0)


class ProductOut(BaseModel):
    id: int
    sku: str
    name: str
    price_cents: int
    stock: int


class StockIn(BaseModel):
    stock: int = Field(ge=0)


class CartItemIn(BaseModel):
    product_id: int
    quantity: int = Field(default=1, ge=1, le=99)


class CartLine(BaseModel):
    product_id: int
    sku: str
    name: str
    unit_price_cents: int
    quantity: int
    line_total_cents: int


class CartOut(BaseModel):
    cart_id: str
    items: list[CartLine]
    total_cents: int


class CheckoutIn(BaseModel):
    card_token: str = Field(min_length=1, max_length=64)


class OrderItemOut(BaseModel):
    product_id: int
    sku: str
    name: str
    unit_price_cents: int
    quantity: int


class OrderOut(BaseModel):
    id: int
    status: str
    total_cents: int
    payment_reference: str | None
    failure_reason: str | None
    items: list[OrderItemOut]
