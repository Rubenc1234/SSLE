#!/usr/bin/env python3
"""Gera manifest.json de uma instância a partir das cópias verificadas
deixadas pelo lib.sh em security/out/<env>/instance-manifests/<service_id>/."""
import argparse
import hashlib
import json
import os
import time


def sha256_file(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--service-id", required=True)
    p.add_argument("--copies-dir", required=True)
    p.add_argument("--target-env", required=True)
    p.add_argument("--target-unit", required=True)
    p.add_argument("--extra", nargs="*", default=[],
                   help="local:destino, ex. keys.json:/etc/ssle/keys.json")
    args = p.parse_args()

    files = {
        args.target_env: sha256_file(os.path.join(args.copies_dir, "env")),
        args.target_unit: sha256_file(os.path.join(args.copies_dir, "ssle.service")),
    }

    for pair in args.extra:
        local, dest = pair.split(":", 1)
        files[dest] = sha256_file(os.path.join(args.copies_dir, local))

    manifest = {
        "kind": "instance-manifest",
        "service_id": args.service_id,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "files": files,
    }

    out_path = os.path.join(args.copies_dir, "manifest.json")
    with open(out_path, "w") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)


if __name__ == "__main__":
    main()
