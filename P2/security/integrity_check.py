#!/usr/bin/env python3
"""Verificador de integridade (Supply Chain).

Em produção corre no host Incus e verifica os contentores descritos pelos
instance-manifests em security/out/<SEC_ENV>/instance-manifests/.

A interface Target/DirTarget/IncusTarget permite testar a lógica localmente
sem alterar a CLI de produção. A CLI não disponibiliza --config nem --dir.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Iterable

sys.dont_write_bytecode = True
from layout import SERVICE, layout  # noqa: E402


ROOT = Path(__file__).resolve().parent.parent
SEC = ROOT / "security" / "out" / os.environ.get("SEC_ENV", "incus")
RELEASES = ROOT / "security" / "releases"
PUBLIC_KEY = ROOT / "security" / "release_key.pub"

MIN_RESTART_INTERVAL = 60
PULL_ATTEMPTS = 3
PULL_RETRY_DELAY = 1.0

INSTANCE_FILES = {
    "/etc/ssle/env": "env",
    "/etc/systemd/system/ssle.service": "ssle.service",
    "/etc/ssle/keys.json": "keys.json",
    "/etc/ssle/policy.json": "policy.json",
}
SECRETS = {
    "/etc/ssle/keys.json",
    "/etc/ssle/policy.json",
}
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class IntegrityError(Exception):
    """Erro de verificação, acesso ao alvo ou reposição."""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# Alvos: interface comum, testes locais e Incus em produção
# ---------------------------------------------------------------------------

class Target:
    """Interface comum para um conjunto de ficheiros num alvo."""

    def hash_many(self, paths: list[str]) -> dict[str, str | None]:
        """Devolve {caminho: SHA256}; None significa ficheiro inexistente."""
        raise NotImplementedError

    def write(
        self,
        path: str,
        content: bytes,
        mode: int = 0o644,
        owner: str | None = None,
    ) -> None:
        """Escreve o conteúdo no caminho do alvo."""
        raise NotImplementedError

    def list_files(self) -> set[str]:
        """Lista ficheiros monitorizados adicionais; por omissão, nenhum."""
        return set()

    def restart_service(self) -> None:
        raise NotImplementedError


class DirTarget(Target):
    """Alvo numa pasta local; útil para testes sem Incus.

    Os caminhos absolutos do contentor são mapeados para dentro de root.
    Ex.: /etc/ssle/env -> <root>/etc/ssle/env.
    """

    def __init__(
        self,
        root: str | os.PathLike,
        restart_cmd: list[str] | None = None,
        monitored_roots: Iterable[str] = ("/opt/ssle",),
    ):
        self.root = os.path.realpath(os.fspath(root))
        self.restart_cmd = restart_cmd
        self.monitored_roots = tuple(monitored_roots)
        os.makedirs(self.root, exist_ok=True)

    def _full(self, path: str) -> str:
        if not isinstance(path, str) or not path.startswith("/"):
            raise IntegrityError(f"caminho do alvo tem de ser absoluto: {path!r}")

        full = os.path.realpath(
            os.path.join(self.root, path.lstrip("/"))
        )

        try:
            inside = os.path.commonpath([self.root, full]) == self.root
        except ValueError:
            inside = False

        if not inside:
            raise IntegrityError(f"caminho fora da raiz do alvo: {path}")

        return full

    def hash_many(self, paths: list[str]) -> dict[str, str | None]:
        result: dict[str, str | None] = {}

        for path in paths:
            full = self._full(path)
            if not os.path.isfile(full):
                result[path] = None
                continue

            digest = hashlib.sha256()
            with open(full, "rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
            result[path] = digest.hexdigest()

        return result

    def write(
        self,
        path: str,
        content: bytes,
        mode: int = 0o644,
        owner: str | None = None,
    ) -> None:
        del owner  # ownership ssle:ssle só existe no alvo Incus
        full = self._full(path)
        parent = os.path.dirname(full)
        os.makedirs(parent, exist_ok=True)

        fd, tmp_path = tempfile.mkstemp(prefix=".integrity-", dir=parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(tmp_path, mode)
            os.replace(tmp_path, full)
        finally:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)

    def list_files(self) -> set[str]:
        found: set[str] = set()
        for root_path in self.monitored_roots:
            full_root = self._full(root_path)
            if not os.path.isdir(full_root):
                continue
            for current, dirs, files in os.walk(full_root):
                # Não seguir symlinks para fora da raiz monitorizada.
                dirs[:] = [
                    d for d in dirs
                    if not os.path.islink(os.path.join(current, d))
                ]
                for filename in files:
                    full = os.path.join(current, filename)
                    relative = os.path.relpath(full, self.root)
                    found.add("/" + relative.replace(os.sep, "/"))
        return found

    def restart_service(self) -> None:
        if self.restart_cmd:
            subprocess.run(self.restart_cmd, check=True)
        else:
            print(
                "[integrity] DirTarget: reinício ignorado "
                "(restart_cmd não definido)",
                flush=True,
            )


class IncusTarget(Target):
    """Alvo num contentor Incus."""

    def __init__(
        self,
        container: str,
        unit: str = "ssle",
        pull_attempts: int = PULL_ATTEMPTS,
        pull_retry_delay: float = PULL_RETRY_DELAY,
    ):
        self.container = container
        self.unit = unit
        self.pull_attempts = pull_attempts
        self.pull_retry_delay = pull_retry_delay

    def _incus(self, *args: str, timeout: int = 30) -> subprocess.CompletedProcess:
        try:
            return subprocess.run(
                ["incus", *args],
                capture_output=True,
                timeout=timeout,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise IntegrityError(
                f"comando Incus falhou em {self.container}: {exc}"
            ) from exc

    def _exec(self, *args: str) -> subprocess.CompletedProcess:
        return self._incus(
            "exec", self.container, "--", *args
        )

    @staticmethod
    def _stderr(result: subprocess.CompletedProcess) -> str:
        return result.stderr.decode(errors="replace").strip()

    def hash_many(self, paths: list[str]) -> dict[str, str | None]:
        if not paths:
            return {}

        # Cada caminho é escapado individualmente. O formato MISSING permite
        # distinguir um ficheiro ausente de uma falha do comando Incus.
        commands = []
        for path in paths:
            if not path.startswith("/") or "\n" in path or "\r" in path:
                raise IntegrityError(f"caminho remoto inválido: {path!r}")
            quoted = shlex.quote(path)
            commands.append(
                f"if [ -f {quoted} ]; then "
                f"sha256sum -- {quoted}; "
                f"else printf 'MISSING\\t%s\\n' {quoted}; fi"
            )

        result = self._exec("sh", "-c", "; ".join(commands))
        if result.returncode != 0:
            raise IntegrityError(
                f"incus exec/hash falhou em {self.container}: "
                f"{self._stderr(result)}"
            )

        hashes: dict[str, str | None] = {path: None for path in paths}
        for line in result.stdout.decode(errors="replace").splitlines():
            if line.startswith("MISSING\t"):
                missing_path = line.split("\t", 1)[1]
                if missing_path in hashes:
                    hashes[missing_path] = None
                continue

            digest, separator, reported_path = line.partition("  ")
            if separator and reported_path in hashes and SHA256_RE.fullmatch(digest):
                hashes[reported_path] = digest

        # Se um caminho não apareceu no output, não o tratamos como ausente:
        # pode ter havido output incompleto ou inesperado.
        for path in paths:
            if path not in hashes:
                raise IntegrityError(f"hash remoto não devolvido para {path}")

        return hashes

    def write(
        self,
        path: str,
        content: bytes,
        mode: int = 0o644,
        owner: str | None = None,
    ) -> None:
        if not path.startswith("/"):
            raise IntegrityError(f"caminho remoto inválido: {path}")

        fd, tmp_path = tempfile.mkstemp(prefix="ssle-integrity-")
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())

            result = self._incus(
                "file", "push",
                "--create-dirs",
                f"--mode={mode:04o}",
                "--uid=0",
                "--gid=0",
                tmp_path,
                f"{self.container}{path}",
            )
            if result.returncode != 0:
                raise IntegrityError(
                    f"incus file push falhou para {path} em {self.container}: "
                    f"{self._stderr(result)}"
                )
        finally:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)

        if owner:
            result = self._exec("chown", owner, path)
            if result.returncode != 0:
                raise IntegrityError(
                    f"chown {owner} falhou para {path} em {self.container}: "
                    f"{self._stderr(result)}"
                )

    def list_files(self) -> set[str]:
        roots = ["/opt/ssle"]
        dropin = "/etc/systemd/system/ssle.service.d"

        check = self._exec("test", "-d", dropin)
        if check.returncode == 0:
            roots.append(dropin)
        elif check.returncode != 1:
            raise IntegrityError(
                f"não foi possível verificar {dropin} em {self.container}: "
                f"{self._stderr(check)}"
            )

        result = self._exec("find", *roots, "!", "-type", "d")
        if result.returncode != 0:
            raise IntegrityError(
                f"find falhou em {self.container}: {self._stderr(result)}"
            )

        return {
            line
            for line in result.stdout.decode(errors="replace").splitlines()
            if line
        }

    def restart_service(self) -> None:
        reload_result = self._exec("systemctl", "daemon-reload")
        if reload_result.returncode != 0:
            raise IntegrityError(
                f"systemctl daemon-reload falhou em {self.container}: "
                f"{self._stderr(reload_result)}"
            )

        restart_result = self._exec("systemctl", "restart", self.unit)
        if restart_result.returncode != 0:
            raise IntegrityError(
                f"restart de {self.unit} falhou em {self.container}: "
                f"{self._stderr(restart_result)}"
            )


# ---------------------------------------------------------------------------
# Assinaturas e manifests
# ---------------------------------------------------------------------------

def verified(manifest_path: Path) -> dict:
    """Verifica assinatura OpenSSH (fail-closed) e devolve o JSON."""
    signature_path = Path(f"{manifest_path}.sig")

    if not manifest_path.is_file():
        raise IntegrityError(f"manifest inexistente: {manifest_path}")
    if not signature_path.is_file():
        raise IntegrityError(f"manifest sem assinatura: {manifest_path}.sig")
    if not PUBLIC_KEY.is_file() or PUBLIC_KEY.stat().st_size == 0:
        raise IntegrityError(f"chave pública inexistente ou vazia: {PUBLIC_KEY}")

    data = manifest_path.read_bytes()
    public_key = PUBLIC_KEY.read_text(encoding="utf-8").strip()
    if not public_key:
        raise IntegrityError(f"chave pública vazia: {PUBLIC_KEY}")

    with tempfile.NamedTemporaryFile("w", encoding="utf-8") as signers:
        signers.write(
            f'* namespaces="ssle-release" {public_key}\n'
        )
        signers.flush()

        try:
            result = subprocess.run(
                [
                    "ssh-keygen", "-Y", "verify",
                    "-f", signers.name,
                    "-I", "ssle-release",
                    "-n", "ssle-release",
                    "-s", str(signature_path),
                ],
                input=data,
                capture_output=True,
                timeout=30,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise IntegrityError(f"não foi possível verificar assinatura: {exc}") from exc

    if result.returncode != 0:
        raise IntegrityError(
            f"assinatura inválida em {manifest_path}: "
            f"{result.stderr.decode(errors='replace').strip()}"
        )

    try:
        manifest = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IntegrityError(f"JSON inválido em {manifest_path}: {exc}") from exc

    if not isinstance(manifest, dict):
        raise IntegrityError(f"formato de manifest inválido: {manifest_path}")

    return manifest


def _validate_files_map(files: object, label: str) -> dict[str, str]:
    if not isinstance(files, dict) or not files:
        raise IntegrityError(f"campo files inválido ou vazio em {label}")

    validated: dict[str, str] = {}
    for path, digest in files.items():
        if not isinstance(path, str) or not path:
            raise IntegrityError(f"caminho inválido em {label}")
        if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
            raise IntegrityError(f"SHA-256 inválido para {path} em {label}")
        validated[path] = digest

    return validated


def expected(name: str) -> dict[str, tuple[Path, str]]:
    """Devolve {destino: (cópia local verificada, hash assinado)}."""
    release = RELEASES / "current"
    version_file = SEC / "installed_version"

    try:
        version = version_file.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise IntegrityError(f"não foi possível ler installed_version: {exc}") from exc

    code = verified(release / "manifest.json")
    if code.get("kind") != "code-manifest" or code.get("version") != version:
        raise IntegrityError(
            f"release current não corresponde à versão instalada ({version})"
        )

    code_files = _validate_files_map(code.get("files"), "code-manifest")

    # O tipo é o primeiro elemento do nome, por exemplo registry-pt-aveiro-...
    service_type = name.split("-", 1)[0]
    if service_type not in SERVICE:
        raise IntegrityError(f"tipo de serviço desconhecido no nome {name!r}")

    copies = SEC / "instance-manifests" / name
    instance = verified(copies / "manifest.json")

    if (
        instance.get("kind") != "instance-manifest"
        or instance.get("service_id") != name
    ):
        raise IntegrityError(f"instance-manifest não pertence a {name}")

    instance_files = _validate_files_map(
        instance.get("files"), f"instance-manifest de {name}"
    )

    result: dict[str, tuple[Path, str]] = {}
    for source_rel, destination in layout(service_type).items():
        if source_rel not in code_files:
            raise IntegrityError(
                f"{source_rel} não está coberto pelo code-manifest"
            )

        source_rel_path = Path(source_rel)
        if source_rel_path.is_absolute() or ".." in source_rel_path.parts:
            raise IntegrityError(f"caminho de origem inválido: {source_rel}")

        result[destination] = (
            release.joinpath(*source_rel_path.parts),
            code_files[source_rel],
        )

    for destination, digest in instance_files.items():
        if destination not in INSTANCE_FILES:
            raise IntegrityError(
                f"destino desconhecido no instance-manifest: {destination}"
            )

        local_name = INSTANCE_FILES[destination]
        result[destination] = (copies / local_name, digest)

    return result


# ---------------------------------------------------------------------------
# Verificação, reposição e controlo de reinícios
# ---------------------------------------------------------------------------

class RestartLimiter:
    """Limita a frequência de reinícios por serviço."""

    def __init__(self, min_interval: float = MIN_RESTART_INTERVAL):
        self.min_interval = min_interval
        self.last_restart: dict[str, float] = {}

    def allow(self, service_id: str) -> bool:
        now = time.monotonic()
        last = self.last_restart.get(service_id, float("-inf"))
        return now - last >= self.min_interval

    def record(self, service_id: str) -> None:
        self.last_restart[service_id] = time.monotonic()


def check(
    name: str,
    target: Target,
    files: dict[str, tuple[Path, str]],
    pending: set[str],
    limiter: RestartLimiter,
) -> bool:
    """Verifica um alvo; repõe divergências e reinicia apenas após reposição total."""
    if not files:
        raise IntegrityError(f"nenhum ficheiro esperado para {name}")

    actual_hashes = target.hash_many(list(files))
    clean = True
    restore_failed = False

    for destination, (source_path, expected_hash) in files.items():
        actual_hash = actual_hashes.get(destination)

        if actual_hash == expected_hash:
            continue

        clean = False
        print(
            f"INTEGRITY_FAIL service={name} file={destination}",
            flush=True,
        )

        try:
            content = source_path.read_bytes()
        except OSError as exc:
            restore_failed = True
            print(
                f"INTEGRITY_FATAL service={name} file={destination} "
                f"cópia de origem indisponível: {exc}",
                flush=True,
            )
            continue

        if sha256(content) != expected_hash:
            restore_failed = True
            print(
                f"INTEGRITY_FATAL service={name} file={destination} "
                "cópia de origem não corresponde ao hash assinado",
                flush=True,
            )
            continue

        mode = 0o600 if destination in SECRETS else 0o644
        owner = "ssle:ssle" if destination in SECRETS else None

        try:
            target.write(destination, content, mode=mode, owner=owner)
        except Exception as exc:
            restore_failed = True
            print(
                f"INTEGRITY_FATAL service={name} file={destination} "
                f"falha na reposição: {exc}",
                flush=True,
            )
            continue

        pending.add(name)
        print(
            f"INTEGRITY_RESTORED service={name} file={destination}",
            flush=True,
        )

    # Ficheiros inesperados são reportados, mas não apagados automaticamente.
    for path in target.list_files():
        if path not in files:
            clean = False
            print(
                f"INTEGRITY_UNEXPECTED service={name} file={path}",
                flush=True,
            )

    # Não reiniciar se alguma das reposições falhou: pode ficar uma mistura
    # de versões/configurações e o restart não seria uma recuperação segura.
    if restore_failed:
        clean = False
        print(
            f"INTEGRITY_FATAL service={name} "
            "restart cancelado: reposição incompleta",
            flush=True,
        )
        return clean

    if name in pending:
        clean = False

        if limiter.allow(name):
            target.restart_service()
            limiter.record(name)
            pending.discard(name)
            print(f"INTEGRITY_RESTART service={name}", flush=True)
        else:
            print(
                f"INTEGRITY_RESTART_SKIPPED service={name} "
                f"(mínimo {MIN_RESTART_INTERVAL}s entre reinícios)",
                flush=True,
            )

    return clean


# ---------------------------------------------------------------------------
# Ciclo de produção no host Incus
# ---------------------------------------------------------------------------

def container_names() -> list[str]:
    manifests_dir = SEC / "instance-manifests"
    if not manifests_dir.is_dir():
        raise IntegrityError(f"diretório inexistente: {manifests_dir}")

    return sorted(
        path.name
        for path in manifests_dir.iterdir()
        if path.is_dir()
    )


def run_cycle(
    pending: set[str],
    limiter: RestartLimiter,
) -> bool:
    names = container_names()
    if not names:
        print("INTEGRITY_FATAL sem instance-manifests", flush=True)
        return False

    all_ok = True
    for name in names:
        try:
            state = subprocess.run(
                ["incus", "list", f"^{name}$", "--format", "csv", "-c", "s"],
                capture_output=True,
                timeout=30,
            )
            if state.returncode != 0:
                raise IntegrityError(
                    "incus list falhou: "
                    + state.stderr.decode(errors="replace").strip()
                )
            if state.stdout.strip() != b"RUNNING":
                raise IntegrityError("contentor não está RUNNING")

            files = expected(name)
            target = IncusTarget(name)
            if check(name, target, files, pending, limiter):
                print(f"[integrity] {name}: ok", flush=True)
            else:
                all_ok = False

        except Exception as exc:
            all_ok = False
            print(
                f"INTEGRITY_FATAL service={name} {exc}",
                flush=True,
            )

    return all_ok


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Verificador de integridade dos serviços SSLE em Incus"
    )
    parser.add_argument("--interval", type=float, default=30.0)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()

    if args.interval <= 0:
        parser.error("--interval tem de ser superior a zero")

    SEC.mkdir(parents=True, exist_ok=True)
    lock_path = SEC / "update.lock"

    pending: set[str] = set()
    limiter = RestartLimiter()

    while True:
        try:
            # O modo a+ não trunca o lock partilhado com update.sh.
            with open(lock_path, "a+", encoding="utf-8") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                ok = run_cycle(pending, limiter)
                fcntl.flock(lock, fcntl.LOCK_UN)
        except Exception as exc:
            ok = False
            print(f"INTEGRITY_FATAL ciclo: {exc}", flush=True)

        if args.once:
            sys.exit(0 if ok else 1)

        time.sleep(args.interval)


if __name__ == "__main__":
    main()
