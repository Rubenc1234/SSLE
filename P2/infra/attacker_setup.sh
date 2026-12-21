#!/usr/bin/env bash
# Prepara o contentor do atacante: copia attacker.py, common/auth.py e,
# opcionalmente, a chave "roubada" de um sensor para o modo stolen-key.
# Não executa nenhum ataque — isso é feito por run_attack.sh.
#
# uso: ./infra/attacker_setup.sh [--with-stolen-key]
set -euo pipefail
source "$(dirname "$0")/lib.sh"

ATTACKER="attacker-pt-aveiro-dc1-r99-n99"
STOLEN_SENSOR="sensor-pt-aveiro-dc1-r02-n03"

echo "[*] A copiar código para $ATTACKER..."
incus exec "$ATTACKER" -- mkdir -p /root/common
incus file push "$ROOT/ADTree/attacker.py" "$ATTACKER/root/attacker.py"
incus file push "$ROOT/common/auth.py" "$ATTACKER/root/common/auth.py"

if [ -f "$ROOT/common/__init__.py" ]; then
    incus file push "$ROOT/common/__init__.py" "$ATTACKER/root/common/__init__.py"
else
    : > /tmp/ssle_empty_init
    incus file push /tmp/ssle_empty_init "$ATTACKER/root/common/__init__.py"
    rm -f /tmp/ssle_empty_init
fi

if [ "${1:-}" = "--with-stolen-key" ]; then
    echo "[*] A copiar chave 'roubada' de $STOLEN_SENSOR (modo stolen-key)..."
    incus exec "$ATTACKER" -- mkdir -p /root/keys
    incus file push "$SEC/keys/$STOLEN_SENSOR.json" "$ATTACKER/root/keys/$STOLEN_SENSOR.json"
fi

echo "[OK] Contentor do atacante atualizado e pronto."