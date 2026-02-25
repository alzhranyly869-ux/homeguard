from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import subprocess, re

app = FastAPI(title="HomeGuard Action Engine")

IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")

class IPReq(BaseModel):
    ip: str

def run(cmd: list[str]) -> str:
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(p.stderr.strip() or p.stdout.strip())
    return p.stdout.strip()

@app.get("/health")
def health():
    return {"ok": True}

@app.post("/isolate")
def isolate(req: IPReq):
    ip = req.ip.strip()
    if not IPV4_RE.match(ip):
        raise HTTPException(400, "Invalid IPv4")
    out = run(["nft", "add", "element", "inet", "homeguard", "blocked_ipv4", "{", ip, "}"])
    return {"status": "isolated", "ip": ip, "detail": out}

@app.post("/release")
def release(req: IPReq):
    ip = req.ip.strip()
    if not IPV4_RE.match(ip):
        raise HTTPException(400, "Invalid IPv4")
    out = run(["nft", "delete", "element", "inet", "homeguard", "blocked_ipv4", "{", ip, "}"])
    return {"status": "released", "ip": ip, "detail": out}

@app.get("/list")
def list_blocked():
    out = run(["nft", "list", "set", "inet", "homeguard", "blocked_ipv4"])
    return {"raw": out}
