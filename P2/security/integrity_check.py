#!/usr/bin/env python3
"""
Verificador de integridade periódico (Supply Chain).

Lê os manifests assinados (código + segredos) de um serviço, verifica os
ficheiros reais no alvo, e repõe + reinicia em caso de divergência, com
um intervalo mínimo entre reinícios para não se tornar ele próprio um DoS.

Modo --dir: alvo é uma pasta local (para testar sem Incus).
Modo --incus: alvo é um contentor Incus (pendente de confirmação de
caminhos e do mecanismo de arranque do serviço).
"""
import argparse
import hashlib
import json
import os
import shlex
import subprocess
import sys
import time
import tempfile

PUBLIC_KEY_PATH = "security/release_key.pub"
ALLOWED_SIGNERS_LINE = f"ssle-release namespaces=\"ssle-release\""  # ver nota abaixo
MIN_RESTART_INTERVAL = 60  # segundos entre reinícios do mesmo serviço


class IntegrityError(Exception):
    pass


# --------------------------------------------------
# Alvo: onde estão os ficheiros a verificar
# --------------------------------------------------

class Target:
    """Interface comum para os alvos de verificação."""

    def hash_many(self, paths: list[str]) -> dict[str, str | None]:
        """Devolve {path: sha256_hex} ou {path: None} se não existir."""
        raise NotImplementedError

    def write(self, path: str, content: bytes) -> None:
        raise NotImplementedError

    def restart_service(self) -> None:
        raise NotImplementedError


class DirTarget(Target):
    """Alvo é uma pasta local. Usado para testes sem Incus."""

    def __init__(self, root: str, restart_cmd: list[str] | None = None):
        self.root = os.path.abspath(root)
        self.restart_cmd = restart_cmd

    def _full(self, path: str) -> str:
        full = os.path.abspath(os.path.join(self.root, path.lstrip("/")))

        if os.path.commonpath([self.root, full]) != self.root:
            raise IntegrityError(
                f"caminho fora da raiz do alvo: {path}"
            )

        return full

    def hash_many(self, paths: list[str]) -> dict[str, str | None]:
        result = {}

        for path in paths:
            full = self._full(path)

            if not os.path.isfile(full):
                result[path] = None
                continue

            with open(full, "rb") as f:
                result[path] = hashlib.sha256(f.read()).hexdigest()

        return result

    def write(self, path: str, content: bytes) -> None:
        full = self._full(path)
        os.makedirs(os.path.dirname(full), exist_ok=True)

        with open(full, "wb") as f:
            f.write(content)

    def restart_service(self) -> None:
        if self.restart_cmd:
            subprocess.run(self.restart_cmd, check=True)
        else:
            print(
                "[integrity] (modo --dir sem --restart-cmd: "
                "a saltar reinício)"
            )


class IncusTarget(Target):
    """Alvo é um contentor Incus."""

    def __init__(self, container: str, unit: str = "ssle"):
        self.container = container
        self.unit = unit

    def _exec(self, args: list[str]) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["incus", "exec", self.container, "--"] + args,
            capture_output=True
        )

    def hash_many(self, paths: list[str]) -> dict[str, str | None]:
        if not paths:
            return {}

        commands = []

        for path in paths:
            quoted_path = shlex.quote(path)

            commands.append(
                f"sha256sum -- {quoted_path} 2>/dev/null "
                f"|| printf 'MISSING %s\\n' {quoted_path}"
            )

        script = "; ".join(commands)

        result = self._exec(["sh", "-c", script])

        if result.returncode != 0:
            raise IntegrityError(
                f"incus exec falhou em {self.container}: "
                f"{result.stderr.decode(errors='replace')}"
            )

        hashes: dict[str, str | None] = {
            path: None for path in paths
        }

        for line in result.stdout.decode(
            errors="replace"
        ).splitlines():

            if line.startswith("MISSING "):
                continue

            h, separator, path = line.partition("  ")

            if separator and path in hashes and len(h) == 64:
                hashes[path] = h

        return hashes

    def write(self, path: str, content: bytes) -> None:
        remote_path = path if path.startswith("/") else "/" + path

        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp.write(content)
            tmp_path = tmp.name

        try:
            result = subprocess.run(
                [
                    "incus",
                    "file",
                    "push",
                    tmp_path,
                    f"{self.container}{remote_path}"
                ],
                capture_output=True
            )

            if result.returncode != 0:
                raise IntegrityError(
                    f"incus file push falhou para {path} "
                    f"em {self.container}: "
                    f"{result.stderr.decode(errors='replace')}"
                )

        finally:
            os.unlink(tmp_path)

    def restart_service(self) -> None:
        result = self._exec(
            ["systemctl", "restart", self.unit]
        )

        if result.returncode != 0:
            raise IntegrityError(
                f"restart falhou em {self.container}: "
                f"{result.stderr.decode(errors='replace')}"
            )


# --------------------------------------------------
# Manifests
# --------------------------------------------------

def _write_allowed_signers(tmp_path: str):
    with open(PUBLIC_KEY_PATH) as f:
        pub = f.read().strip()
    with open(tmp_path, "w") as f:
        f.write(f'* namespaces="ssle-release" {pub}\n')


def load_and_verify_manifest(manifest_path: str) -> dict:
    """Verifica a assinatura (ssh-keygen -Y verify) e devolve o manifest."""
    sig_path = manifest_path + ".sig"
    if not os.path.exists(sig_path):
        raise IntegrityError(f"manifest sem assinatura: {manifest_path}")

    allowed_signers = "/tmp/ssle_allowed_signers"
    _write_allowed_signers(allowed_signers)

    with open(manifest_path, "rb") as f:
        manifest_bytes = f.read()

    result = subprocess.run(
        ["ssh-keygen", "-Y", "verify",
         "-f", allowed_signers,
         "-I", "ssle-release",
         "-n", "ssle-release",
         "-s", sig_path],
        input=manifest_bytes,
        capture_output=True
    )

    if result.returncode != 0:
        raise IntegrityError(
            f"assinatura inválida em {manifest_path}: {result.stderr.decode()}"
        )

    return json.loads(manifest_bytes)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --------------------------------------------------
# Verificação de um serviço
# --------------------------------------------------

class RestartLimiter:
    """Evita que uma reposição em ciclo se torne um DoS próprio."""

    def __init__(self, min_interval=MIN_RESTART_INTERVAL):
        self.min_interval = min_interval
        self._last_restart = {}  # service_id -> timestamp

    def allow(self, service_id: str) -> bool:
        now = time.monotonic()
        last = self._last_restart.get(service_id, 0)
        if now - last < self.min_interval:
            return False
        self._last_restart[service_id] = now
        return True


def check_service(
    service_id: str,
    target: Target,
    code_release_dir: str,
    code_manifest_path: str,
    instance_copies_dir: str,
    instance_manifest_path: str,
    limiter: RestartLimiter
) -> bool:
    manifests = [
        ("code", load_and_verify_manifest(code_manifest_path), code_release_dir),
    ]
    if os.path.exists(instance_manifest_path):
        manifests.append(
            ("instance", load_and_verify_manifest(instance_manifest_path), instance_copies_dir)
        )

    tampered = []

    for kind, manifest, verified_source_dir in manifests:
        paths = list(manifest["files"].keys())
        actual_hashes = target.hash_many(paths)

        for path, expected_hash in manifest["files"].items():
            actual = actual_hashes.get(path)
            if actual != expected_hash:
                tampered.append((kind, path, expected_hash, verified_source_dir))

    if not tampered:
        return True

    for kind, path, expected_hash, verified_source_dir in tampered:
        print(f"INTEGRITY_FAIL service={service_id} kind={kind} file={path}", flush=True)

        # instance-manifest guarda os ficheiros com nomes locais fixos
        # (env, ssle.service, keys.json, policy.json), não pelo caminho
        # de destino; code-manifest usa o próprio caminho do repo.
        local_name = {
            "/etc/ssle/env": "env",
            "/etc/systemd/system/ssle.service": "ssle.service",
            "/etc/ssle/keys.json": "keys.json",
            "/etc/ssle/policy.json": "policy.json",
        }.get(path, path)

        source_path = os.path.join(verified_source_dir, local_name)
        if not os.path.exists(source_path):
            print(f"INTEGRITY_FATAL service={service_id} file={path} "
                  f"sem cópia de origem para repor", flush=True)
            continue

        with open(source_path, "rb") as f:
            source_bytes = f.read()

        if hashlib.sha256(source_bytes).hexdigest() != expected_hash:
            print(f"INTEGRITY_FATAL service={service_id} file={path} "
                  f"a própria cópia de release não bate com o manifest; "
                  f"não é seguro repor automaticamente", flush=True)
            continue

        target.write(path, source_bytes)
        print(f"INTEGRITY_RESTORED service={service_id} file={path}", flush=True)

    if limiter.allow(service_id):
        target.restart_service()
        print(f"INTEGRITY_RESTART service={service_id}", flush=True)
    else:
        print(f"INTEGRITY_RESTART_SKIPPED service={service_id} "
              f"(reinícios demasiado frequentes)", flush=True)

    return False


# --------------------------------------------------
# CLI
# --------------------------------------------------

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True,
                        help="JSON: {service_id: {dir ou container, release_dir, "
                             "code_manifest, secrets_manifest, restart_cmd}}")
    parser.add_argument("--interval", type=float, default=10.0,
                        help="segundos entre ciclos")
    parser.add_argument("--once", action="store_true",
                        help="corre um único ciclo e sai (para testes)")
    args = parser.parse_args()

    with open(args.config) as f:
        config = json.load(f)

    limiter = RestartLimiter()

    while True:
        for service_id, cfg in config.items():
            if "dir" in cfg:
                target = DirTarget(cfg["dir"], cfg.get("restart_cmd"))
            else:
                target = IncusTarget(
                    cfg["container"],
                    cfg.get("unit", "ssle")
                )

            try:
                ok = check_service(
                    service_id, target,
                    cfg["release_dir"],
                    cfg["code_manifest"],
                    cfg["secrets_manifest"],
                    limiter
                )
                if ok:
                    print(f"[integrity] {service_id}: ok", flush=True)
            except IntegrityError as e:
                print(f"INTEGRITY_FATAL service={service_id} {e}", flush=True)
            except Exception as e:
                print(f"[integrity] erro inesperado em {service_id}: {e}", flush=True)

        if args.once:
            break
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
