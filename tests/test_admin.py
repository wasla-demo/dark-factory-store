from tests.conftest import ADMIN_HEADERS


def test_admin_requires_token(client):
    response = client.post(
        "/admin/products",
        json={"sku": "X-1", "name": "Thing", "price_cents": 100, "stock": 1},
    )
    assert response.status_code == 401


def test_admin_rejects_wrong_token(client):
    response = client.post(
        "/admin/products",
        json={"sku": "X-1", "name": "Thing", "price_cents": 100, "stock": 1},
        headers={"X-Admin-Token": "not-the-token"},
    )
    assert response.status_code == 401


def test_admin_can_add_and_restock(client, product):
    response = client.patch(
        f"/admin/products/{product['id']}/stock", json={"stock": 3}, headers=ADMIN_HEADERS
    )
    assert response.status_code == 200
    assert response.json()["stock"] == 3


def test_admin_cannot_restock_missing_product(client):
    response = client.patch("/admin/products/9999/stock", json={"stock": 3}, headers=ADMIN_HEADERS)
    assert response.status_code == 404
