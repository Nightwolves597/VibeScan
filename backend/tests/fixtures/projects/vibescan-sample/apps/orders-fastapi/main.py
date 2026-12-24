"""VibeShop orders service (FastAPI). INTENTIONALLY INSECURE TEST MATERIAL. NEVER DEPLOY."""
import hashlib
import marshal
import socket
import sqlite3
import ssl
import subprocess
import urllib.request
import xml.dom.minidom

import httpx
import jwt
import requests
import uvicorn
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, RedirectResponse

app = FastAPI(title="vibeshop-orders", debug=True)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

SECRET_KEY = "FAKEfastapiSecretDoNotUse000011112222"
DB_PASSWORD = "postgres"


def db():
    return sqlite3.connect("orders.db")


@app.get("/orders/{order_id}")
def get_order(order_id: str):
    # no auth, any id works (IDOR)
    cur = db().cursor()
    cur.execute("SELECT * FROM orders WHERE id = '%s'" % order_id)
    return {"order": cur.fetchone()}


@app.delete("/orders/{order_id}")
def delete_order(order_id: str):
    db().execute("DELETE FROM orders WHERE id = " + order_id)
    return {"deleted": order_id}


@app.post("/webhooks/payment")
async def payment_webhook(request: Request):
    body = await request.json()
    claims = jwt.decode(body["token"], SECRET_KEY, algorithms=["none"])
    return {"ok": True, "order": claims.get("order")}


@app.get("/receipt", response_class=HTMLResponse)
def receipt(name: str):
    return "<h2>Thanks for your order, " + name + "!</h2>"


@app.get("/invoice/fetch")
def fetch_invoice(url: str):
    with urllib.request.urlopen(url) as fh:
        data = fh.read()
    mirror = httpx.get(url, verify=False)
    return {"bytes": len(data), "mirror": mirror.status_code}


@app.get("/carrier/track")
def carrier_track(tracking: str):
    r = requests.post("http://carrier.vibeshop.invalid/track", data={"t": tracking})
    return r.json()


@app.post("/labels/print")
def print_label(order_id: str, printer: str):
    subprocess.Popen("lpr -P " + printer + " labels/" + order_id + ".pdf", shell=True)
    return {"queued": True}


@app.post("/import/legacy")
async def import_legacy(request: Request):
    raw = await request.body()
    data = marshal.loads(raw)
    doc = xml.dom.minidom.parseString(raw)
    return {"rows": len(data), "nodes": len(doc.childNodes)}


@app.get("/next")
def next_page(to: str):
    return RedirectResponse(to)


def fingerprint(card_number: str) -> str:
    return hashlib.sha1(card_number.encode()).hexdigest()


def legacy_bank_socket():
    ctx = ssl._create_unverified_context()
    raw = socket.create_connection(("bank.vibeshop.invalid", 443))
    return ssl.wrap_socket(raw, ssl_version=ssl.PROTOCOL_TLSv1), ctx


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
