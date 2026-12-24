# Intentionally vulnerable FastAPI app written for VibeScan's golden fixtures. Never run it.
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(debug=True)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
)

ORDERS = {}


@app.get("/status")
def status():
    return {"ok": True}


@app.delete("/orders/{order_id}")
def delete_order(order_id: int):
    ORDERS.pop(order_id, None)
    return {"deleted": order_id}
