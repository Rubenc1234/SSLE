#!/usr/bin/env bash
# Gera e assina o manifest do CÓDIGO PARTILHADO (.py comuns a todas as instâncias).
# Config e segredos (env, ssle.service, keys.json, policy.json) NÃO entram aqui:
# são por instância e vão no manifest gerado pelo lib.sh no deploy.
set -euo pipefail
cd "$(dirname "$0")/.."

PRIVATE_KEY=${RELEASE_KEY:-"$HOME/.ssle-release/release_key"}
VERSION=${1:?"uso: release.sh <versao, ex: 1.3.0>"}
OUT_DIR="security/releases/$VERSION"

if [ ! -f "$PRIVATE_KEY" ]; then
    echo "ERRO: chave privada de release não encontrada em $PRIVATE_KEY" >&2
    exit 1
fi

mkdir -p "$OUT_DIR"

FILES=(
    services/serviceRegistry.py
    services/ingestionService.py
    services/storageService.py
    services/analyticsService.py
    services/temperature.py
    common/__init__.py
    common/auth.py
    monitoring/__init__.py
    monitoring/middleware.py
    monitoring/metrics.py
)

python3 - "$VERSION" "${FILES[@]}" <<'PYEOF' > "$OUT_DIR/manifest.json"
import hashlib, json, sys, time

version = sys.argv[1]
files = sys.argv[2:]

manifest = {
    "kind": "code-manifest",
    "version": version,
    "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "files": {}
}

for path in files:
    with open(path, "rb") as f:
        manifest["files"][path] = hashlib.sha256(f.read()).hexdigest()

print(json.dumps(manifest, indent=2, sort_keys=True))
PYEOF

for f in "${FILES[@]}"; do
    mkdir -p "$OUT_DIR/$(dirname "$f")"
    cp "$f" "$OUT_DIR/$f"
done

rm -f "$OUT_DIR/manifest.json.sig"
ssh-keygen -Y sign -f "$PRIVATE_KEY" -n ssle-release "$OUT_DIR/manifest.json"

echo "[ok] Release $VERSION em $OUT_DIR"
echo "     manifest.json + manifest.json.sig"
