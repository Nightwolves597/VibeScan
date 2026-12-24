from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import BaseModel

from app.errors import ApiError, error_response, install_error_handlers


class Body(BaseModel):
    count: int


def build_app() -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    install_error_handlers(app)

    @app.get("/api-error")
    async def api_error():
        raise ApiError(409, "conflict", "Scan already finished", "Start a new scan instead")

    @app.post("/validate")
    async def validate(body: Body):
        return {"count": body.count}

    @app.get("/boom")
    async def boom():
        raise RuntimeError("kaboom")

    return app


def test_api_error_envelope():
    r = TestClient(build_app()).get("/api-error")
    assert r.status_code == 409
    assert r.json() == {
        "error": {
            "code": "conflict",
            "message": "Scan already finished",
            "hint": "Start a new scan instead",
        }
    }


def test_api_error_attributes_and_default_hint():
    exc = ApiError(404, "not_found", "No such scan")
    assert (exc.status, exc.code, exc.message, exc.hint) == (404, "not_found", "No such scan", "")
    assert str(exc) == "No such scan"


def test_validation_error_envelope_names_the_field():
    r = TestClient(build_app()).post("/validate", json={"count": "many"})
    assert r.status_code == 422
    err = r.json()["error"]
    assert err["code"] == "validation_error"
    assert "body.count" in err["hint"]


def test_unknown_route_and_method_use_envelope():
    client = TestClient(build_app())
    r = client.get("/nope")
    assert r.status_code == 404
    assert r.json()["error"]["code"] == "not_found"
    r = client.post("/boom")
    assert r.status_code == 405
    assert r.json()["error"]["code"] == "method_not_allowed"


def test_unhandled_exception_is_generic_500():
    client = TestClient(build_app(), raise_server_exceptions=False)
    r = client.get("/boom")
    assert r.status_code == 500
    err = r.json()["error"]
    assert err["code"] == "internal_error"
    assert "kaboom" not in err["message"] and "kaboom" not in err["hint"]
    assert err["hint"]


def test_error_response_helper_shape():
    resp = error_response(415, "unsupported_media_type", "Send JSON", "Set Content-Type")
    assert resp.status_code == 415
    assert resp.body == (
        b'{"error":{"code":"unsupported_media_type","message":"Send JSON",'
        b'"hint":"Set Content-Type"}}'
    )
