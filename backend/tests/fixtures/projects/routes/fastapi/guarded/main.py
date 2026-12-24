# FastAPI app with every guard and limiter form, written for VibeScan's golden fixtures.
from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.responses import JSONResponse
from slowapi import Limiter
from slowapi.middleware import SlowAPIMiddleware
from slowapi.util import get_remote_address

from .deps import get_current_user, require_admin
from .routers import reports

app = FastAPI()
limiter = Limiter(key_func=get_remote_address, default_limits=["100/minute"])
app.state.limiter = limiter
app.add_middleware(SlowAPIMiddleware)

orders = APIRouter(prefix="/orders", dependencies=[Depends(get_current_user)])


@app.middleware("http")
async def require_token(request: Request, call_next):
    if request.url.path.startswith("/internal") and "Authorization" not in request.headers:
        return JSONResponse({"detail": "unauthorized"}, status_code=401)
    return await call_next(request)


@app.post("/login")
@limiter.limit("5/minute")
async def login(request: Request):
    form = await request.form()
    return {"user": form.get("username")}


@app.get("/me")
def me(user=Depends(get_current_user)):
    return {"user": user}


@orders.delete("/{order_id}")
def delete_order(order_id: int):
    return {"deleted": order_id}


app.include_router(orders)
app.include_router(reports.router, prefix="/reports", dependencies=[Depends(require_admin)])
