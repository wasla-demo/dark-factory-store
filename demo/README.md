# The demo pull request, as files

The demo is two commits on one branch, so the pull request shows a red check and then a green one:

| patch | what it is | gate |
| --- | --- | --- |
| `0001-Cart-accept-an-explicit-quantity-per-line-item.patch` | the feature, written the way an agent writes it: its own tests pass | **red** on 6 holdout scenarios |
| `0002-Cart-accumulate-repeat-adds-and-count-units-in-line-.patch` | the fix, 2 lines in `app/routers/cart.py` plus a new visible test | **green**, 24 visible + 11 holdout |

The private suite runs black box: the gate builds the image, starts the container, waits for
`/health` and drives the acceptance tests over HTTP against it, so what fails is the built artefact
and not a function the agent could have stubbed.

`scripts/make-demo-pr.sh` applies both, pushes, opens the PR and waits on the checks. To do it by
hand:

```bash
git checkout -b feature/cart-quantity origin/main
git am demo/patches/0001-*.patch
git push -u origin feature/cart-quantity
gh pr create --base main --head feature/cart-quantity \
  --title "Cart: accept an explicit quantity per line item" --body-file demo/pr-body.md
# read the red run, then:
git am demo/patches/0002-*.patch
git push
```

Do not merge from the script. The merge is yours.

## What the red run says

Visible suite: `23 passed`. Holdout: `5 passed, 6 failed`. The six:

```
FAILED .holdout/tests/test_acceptance_cart_quantity.py::test_adding_the_same_product_twice_accumulates
FAILED .holdout/tests/test_acceptance_cart_quantity.py::test_line_total_counts_every_unit
FAILED .holdout/tests/test_acceptance_cart_quantity.py::test_cart_total_sums_quantities_across_lines
FAILED .holdout/tests/test_acceptance_checkout.py::test_checkout_charges_quantity_times_price
FAILED .holdout/tests/test_acceptance_checkout.py::test_stock_drops_by_the_quantity_sold
FAILED .holdout/tests/test_acceptance_checkout.py::test_cannot_oversell_what_is_left
```

The first one, in full:

```
def test_adding_the_same_product_twice_accumulates(client, catalog):
    tea = catalog["TEA-01"]
    assert add(client, tea["id"]).status_code == 201
    response = add(client, tea["id"])
    items = response.json()["items"]
    assert len(items) == 1
>   assert items[0]["quantity"] == 2, f"two adds should be two units, got {items[0]['quantity']}"
E   AssertionError: two adds should be two units, got 1
```

Two bugs, both invisible to the tests the agent wrote for itself: a repeat add overwrote the line
instead of adding to it (`item.quantity = payload.quantity`), and line totals were the unit price
rather than the unit price times the quantity. The fix is `+=` and `* item.quantity`.
