

def test_eab_example_survives_a_key_starting_with_a_dash(client):
    """About one EAB key in 64 starts with '-'; with a space before it, certbot reads it as an option."""
    import shlex

    from conftest import ADMIN

    client.post("/api/v1/teams", headers=ADMIN, json={"name": "eabdash", "contact_email": "e@x.example"})
    app = client.post("/api/v1/apps", headers=ADMIN, json={"team_id": 1, "name": "eabdash", "environment": "dev",
                      "profile": "tls-server", "allowed_domains": ["*.bank.internal"]}).json()
    r = client.post(f"/api/v1/apps/{app['id']}/acme-eab", headers=ADMIN)
    assert r.status_code in (200, 201), r.text
    args = shlex.split(r.json()["example"])
    assert any(a.startswith("--eab-hmac-key=") for a in args)
    assert any(a.startswith("--eab-kid=") for a in args)
