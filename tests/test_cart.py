def test_cart_starts_empty(client):
    response = client.get("/cart")
    assert response.status_code == 200
    assert response.json() == {"cart_id": "default", "items": [], "total_cents": 0}


def test_add_item_to_cart(client, product):
    response = client.post("/cart/items", json={"product_id": product["id"]})
    assert response.status_code == 201
    body = response.json()
    assert len(body["items"]) == 1
    assert body["items"][0]["sku"] == "TEA-01"
    assert body["items"][0]["quantity"] == 1
    assert body["total_cents"] == 250


def test_cart_total_for_two_products(client, product):
    second = client.post(
        "/admin/products",
        json={"sku": "MUG-01", "name": "Enamel mug", "price_cents": 900, "stock": 5},
        headers={"X-Admin-Token": "test-admin-token"},
    ).json()

    client.post("/cart/items", json={"product_id": product["id"]})
    response = client.post("/cart/items", json={"product_id": second["id"]})

    assert response.status_code == 201
    body = response.json()
    assert len(body["items"]) == 2
    assert body["total_cents"] == 1150


def test_remove_item(client, product):
    client.post("/cart/items", json={"product_id": product["id"]})
    response = client.delete(f"/cart/items/{product['id']}")
    assert response.status_code == 200
    assert response.json()["items"] == []


def test_unknown_product_is_404(client):
    assert client.post("/cart/items", json={"product_id": 424242}).status_code == 404


def test_carts_are_separate(client, product):
    client.post("/cart/items", json={"product_id": product["id"]}, headers={"X-Cart-Id": "alice"})
    response = client.get("/cart", headers={"X-Cart-Id": "bob"})
    assert response.json()["items"] == []


def test_add_item_with_quantity(client, product):
    response = client.post("/cart/items", json={"product_id": product["id"], "quantity": 3})
    assert response.status_code == 201
    body = response.json()
    assert body["items"][0]["quantity"] == 3
    assert body["items"][0]["line_total_cents"] == 750


def test_adding_the_same_product_twice_accumulates(client, product):
    client.post("/cart/items", json={"product_id": product["id"], "quantity": 2})
    body = client.post("/cart/items", json={"product_id": product["id"]}).json()

    assert len(body["items"]) == 1
    assert body["items"][0]["quantity"] == 3
    assert body["total_cents"] == 750
