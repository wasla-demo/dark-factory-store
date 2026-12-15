## What this changes

`POST /cart/items` now takes an explicit `quantity` (default `1`, range `1..99`), so a shopper can
add several units in one call instead of posting the endpoint repeatedly.

- `CartItemIn.quantity`, new field
- `POST /cart/items` writes that quantity on a new line
- `GET /cart` unchanged in shape: `quantity` and `line_total_cents` per line, `total_cents` overall
- visible tests updated: `pytest tests` -> 23 passed

## Gate

`.gates/gates.py` locally: secrets, lint and types pass, the visible suite passes. The holdout
stage needs the private acceptance suite, which I cannot clone from here, so CI runs that part.

No migration: `cart_items.quantity` already exists in the schema.

## Not touched

`.gates/`, `.github/workflows/`, `.gitignore`, the payment module.
