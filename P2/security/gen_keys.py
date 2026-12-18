#!/usr/bin/env python3
"""Uso: python3 security/gen_keys.py --env local|incus"""
import argparse, json, os, secrets, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from common.auth import derive_key

REG = "registry-pt-aveiro-dc1-r01-n01"
ING = "ingestion-pt-aveiro-dc1-r01-n02"
STO = "storage-pt-aveiro-dc1-r02-n01"
ANA = "analytics-pt-aveiro-dc1-r02-n02"
SEN = ["sensor-pt-aveiro-dc1-r02-n03", "sensor-pt-aveiro-dc1-r03-n01"]

# id -> (name, type, porta)
SERVICES = {
    ING: ("ingestion-service", "ingestion", 5001),
    STO: ("storage-service", "storage", 5002),
    ANA: ("analytics-service", "analytics", 5003),
}

# (emissor, recetor): quem pode falar com quem
LINKS = [(i, REG) for i in [ING, STO, ANA, *SEN]]
LINKS += [(s, ING) for s in SEN]
LINKS += [(ING, STO)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--env", choices=["local", "incus"], required=True)
    env = ap.parse_args().env

    # cria chave mestra (se não existir)
    mk = ROOT / "security" / "master.key"
    if not mk.exists():
        mk.write_text(secrets.token_hex(32))
        mk.chmod(0o600)
    master = bytes.fromhex(mk.read_text().strip())

    out = ROOT / "security" / "out" / env
    (out / "keys").mkdir(parents=True, exist_ok=True)

    # incializa keyrings vaziosa e distribui chaves derivadas
    ids = {REG, *SERVICES, *SEN}
    rings = {i: {"id": i, "send": {}, "recv": {}} for i in ids}
    for a, b in LINKS:
        k = derive_key(master, a, b).hex()
        rings[a]["send"][b] = k
        rings[b]["recv"][a] = k
    # grava keyrings em JSON
    for i, ring in rings.items():
        p = out / "keys" / f"{i}.json"
        p.write_text(json.dumps(ring, indent=2))
        p.chmod(0o600)

    # cria policy.json
    policy = {}
    for sid, (name, typ, port) in SERVICES.items():
        host = "localhost" if env == "local" else f"{sid}.incus"
        policy[sid] = {"name": name, "type": typ, "url": f"http://{host}:{port}"}
    for s in SEN:
        policy[s] = {"name": "sensor", "type": "sensor", "url": "none"}
    (out / "policy.json").write_text(json.dumps(policy, indent=2))
    print(f"[ok] {len(rings)} keyrings + policy.json em {out}")


if __name__ == "__main__":
    main()
