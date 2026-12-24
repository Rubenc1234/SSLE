#!/usr/bin/env bash
#############################################
# 0) Testes de integridade (A/B/C + reversão) — como já tinhas
#############################################
SVC="ingestion-pt-aveiro-dc1-r01-n02"
MANIFEST_DIR="security/out/incus/instance-manifests/$SVC"
BACKUP_DIR="/tmp/ssle_manifest_backup"
LOG_B="/tmp/ssle_test_b.log"

rm -rf "$BACKUP_DIR"
mkdir -p "$BACKUP_DIR"
cp -a "$MANIFEST_DIR/." "$BACKUP_DIR/"

echo "=== [A] Drift em /etc/ssle/env (AUTH_MODE=off) ==="
incus exec "$SVC" -- sed -i '$a AUTH_MODE=off' /etc/ssle/env
python3 security/integrity_check.py --once || true
incus exec "$SVC" -- grep -E '^AUTH_MODE=' /etc/ssle/env || true

echo "=== [B] Rate-limit de restarts (min_interval=60) ==="
: > "$LOG_B"
python3 security/integrity_check.py --interval 10 >"$LOG_B" 2>&1 &
CHECKER_PID=$!
sleep 2
incus exec "$SVC" -- sed -i '$a # ratelimit-1' /opt/ssle/ingestionService.py
sleep 30
incus exec "$SVC" -- sed -i '$a # ratelimit-2' /opt/ssle/ingestionService.py
sleep 20
kill "$CHECKER_PID" 2>/dev/null || true
wait "$CHECKER_PID" 2>/dev/null || true
pgrep -af "integrity_check.py --interval" || true
echo "--- log Teste B ---"
cat "$LOG_B"
# esperado: RESTART logo a seguir ao ratelimit-1; depois, pelo menos
# um RESTART_SKIPPED relativo ao ratelimit-2 (dentro dos 60s)

echo "=== [C] Manifest adulterado (assinatura inválida) ==="
python3 -c '
from pathlib import Path
p = Path("security/out/incus/instance-manifests/ingestion-pt-aveiro-dc1-r01-n02/manifest.json")
s = p.read_text(encoding="utf-8")
p.write_text(s.replace("files", "files_tampered", 1), encoding="utf-8")
'
python3 security/integrity_check.py --once || true

echo "=== [REVERSAO] Repor manifest + confirmar ciclo limpo ==="
rm -rf "$MANIFEST_DIR"
mkdir -p "$MANIFEST_DIR"
cp -a "$BACKUP_DIR/." "$MANIFEST_DIR/"
python3 security/integrity_check.py --once
# esperado: "ok" nos 6 serviços