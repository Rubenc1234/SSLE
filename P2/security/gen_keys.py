#!/usr/bin/env python3
"""Uso: python3 security/gen_keys.py --env local|incus"""
import argparse, json, os, secrets, sys
from pathlib import Path

import hashlib, time, subprocess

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


    # Manifest de segredos: um por serviço, cobrindo o keys.json de cada um
    # e, no caso do Registry, também o policy.json.
    private_key = os.environ.get(
        "RELEASE_KEY", str(Path.home() / ".ssle-release" / "release_key")
    )
    manifests_dir = out / "manifests"
    manifests_dir.mkdir(parents=True, exist_ok=True)

    def file_hash(p: Path) -> str:
        return hashlib.sha256(p.read_bytes()).hexdigest()

    for service_id in ids:
        files = {f"keys.json": file_hash(out / "keys" / f"{service_id}.json")}
        if service_id == REG:
            files["policy.json"] = file_hash(out / "policy.json")

        manifest = {
            "kind": "secrets-manifest",
            "service_id": service_id,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "files": files,
        }

        mpath = manifests_dir / f"{service_id}.json"
        mpath.write_text(json.dumps(manifest, indent=2, sort_keys=True))

        if Path(private_key).exists():
            subprocess.run(
                ["ssh-keygen", "-Y", "sign", "-f", private_key,
                 "-n", "ssle-release", str(mpath)],
                check=True
            )
        else:
            print(f"[aviso] chave de release não encontrada; "
                  f"{mpath} não foi assinado")

    print(f"[ok] manifests de segredos em {manifests_dir}")


if __name__ == "__main__":
    main()
