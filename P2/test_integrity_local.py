import json, shutil, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SEC = ROOT / "security" / "out" / "local"
RELEASE_KEY = Path.home() / ".ssle-release" / "release_key"

NAME = "ingestion-pt-aveiro-dc1-r01-n02"
TYPE = "ingestion"

# "current" aponta para a release testada
current = ROOT / "security" / "releases" / "current"
if current.exists() or current.is_symlink():
    current.unlink()
current.symlink_to(ROOT / "security" / "releases" / "3.0.0")

(SEC / "installed_version").write_text("3.0.0\n")

# instance-manifest fake: env fake, ssle.service fake, keys.json real
copies = SEC / "instance-manifests" / NAME
copies.mkdir(parents=True, exist_ok=True)

(copies / "env").write_text("AUTH_MODE=on\nSERVICE_ID=" + NAME + "\n")
(copies / "ssle.service").write_text("[Unit]\nDescription=fake\n")
shutil.copy(SEC / "keys" / f"{NAME}.json", copies / "keys.json")

manifest = {
    "kind": "instance-manifest",
    "service_id": NAME,
    "files": {
        "/etc/ssle/env": __import__("hashlib").sha256((copies / "env").read_bytes()).hexdigest(),
        "/etc/systemd/system/ssle.service": __import__("hashlib").sha256((copies / "ssle.service").read_bytes()).hexdigest(),
        "/etc/ssle/keys.json": __import__("hashlib").sha256((copies / "keys.json").read_bytes()).hexdigest(),
    },
}
(copies / "manifest.json").write_text(json.dumps(manifest, indent=2))

subprocess.run(
    ["ssh-keygen", "-Y", "sign", "-f", str(RELEASE_KEY), "-n", "ssle-release",
     str(copies / "manifest.json")],
    check=True,
)

print("[ok] instance-manifest de teste criado em", copies)
