from tests.conftest import ADMIN_HEADERS


def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_catalog_starts_empty(client):
    response = client.get("/products")
    assert response.status_code == 200
    assert response.json() == []


def test_admin_created_product_appears_in_catalog(client, product):
    response = client.get("/products")
    assert response.status_code == 200
    body = response.json()
    assert len(body) == 1
    assert body[0]["sku"] == "TEA-01"
    assert body[0]["price_cents"] == 250


def test_get_one_product(client, product):
    response = client.get(f"/products/{product['id']}")
    assert response.status_code == 200
    assert response.json()["name"] == "Black tea, 100g"


def test_missing_product_is_404(client):
    assert client.get("/products/9999").status_code == 404


def test_duplicate_sku_is_rejected(client, product):
    response = client.post(
        "/admin/products",
        json={"sku": "TEA-01", "name": "Another tea", "price_cents": 100, "stock": 1},
        headers=ADMIN_HEADERS,
    )
    assert response.status_code == 409
