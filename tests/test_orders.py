def test_checkout_pays_and_clears_cart(client, product):
    client.post("/cart/items", json={"product_id": product["id"]})

    response = client.post("/orders/checkout", json={"card_token": "tok_ok_visa"})

    assert response.status_code == 200
    order = response.json()
    assert order["status"] == "paid"
    assert order["total_cents"] == 250
    assert order["payment_reference"].startswith("pay_")
    assert order["items"][0]["sku"] == "TEA-01"
    assert client.get("/cart").json()["items"] == []


def test_checkout_reduces_stock(client, product):
    client.post("/cart/items", json={"product_id": product["id"]})
    client.post("/orders/checkout", json={"card_token": "tok_ok_visa"})

    stock = client.get(f"/products/{product['id']}").json()["stock"]
    assert stock == 9


def test_declined_payment_keeps_stock_and_cart(client, product):
    client.post("/cart/items", json={"product_id": product["id"]})

    response = client.post("/orders/checkout", json={"card_token": "tok_declined"})

    assert response.status_code == 402
    assert client.get(f"/products/{product['id']}").json()["stock"] == 10
    assert len(client.get("/cart").json()["items"]) == 1


def test_checkout_empty_cart_is_400(client):
    assert client.post("/orders/checkout", json={"card_token": "tok_ok_visa"}).status_code == 400


def test_order_can_be_read_back(client, product):
    client.post("/cart/items", json={"product_id": product["id"]})
    order = client.post("/orders/checkout", json={"card_token": "tok_ok_visa"}).json()

    response = client.get(f"/orders/{order['id']}")
    assert response.status_code == 200
    assert response.json()["status"] == "paid"


def test_cannot_buy_more_than_stock(client, product):
    for _ in range(11):
        client.post("/cart/items", json={"product_id": product["id"]})

    response = client.post("/orders/checkout", json={"card_token": "tok_ok_visa"})
    assert response.status_code == 409
    assert client.get(f"/products/{product['id']}").json()["stock"] == 10
