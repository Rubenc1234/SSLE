#!/usr/bin/env bash
source "$(dirname "$0")/lib.sh"
sleep 2   # tempo para os serviços se registarem

ATTACKER="attacker-pt-aveiro-dc1-r99-n99"

# --- código: attacker.py precisa de common/auth.py no mesmo PYTHONPATH ---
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

# --- só para o modo stolen-key: chave de um sensor legítimo "roubada" ---
# (não copiar em cenários que não a usem, para não facilitar o acesso)
STOLEN_SENSOR="sensor-pt-aveiro-dc1-r02-n03"
if [ "${1:-}" = "stolen-key" ]; then
    incus exec "$ATTACKER" -- mkdir -p /root/keys
    incus file push "$SEC/keys/$STOLEN_SENSOR.json" "$ATTACKER/root/keys/$STOLEN_SENSOR.json"
fi

incus exec "$ATTACKER" -- env \
  PYTHONPATH=/root \
  REGISTRY_URL="http://registry-pt-aveiro-dc1-r01-n01.incus:5050" \
  INGESTION_URL="http://ingestion-pt-aveiro-dc1-r01-n02.incus:5001" \
  STORAGE_URL="http://storage-pt-aveiro-dc1-r02-n01.incus:5002" \
  INGESTION_SERVICE_ID="ingestion-pt-aveiro-dc1-r01-n02" \
  SEC_KEYS_DIR="/root/keys" \
  STOLEN_SENSOR_ID="$STOLEN_SENSOR" \
  python3 /root/attacker.py "${@:-dos-flood --requests 500 --concurrency 50}"

# Exemplos:
#   ./infra/attacker.sh dos-flood --requests 500 --concurrency 50
#   ./infra/attacker.sh dos-payload --payload-size 500000
#   ./infra/attacker.sh botnet --sensors 10 --requests-per-sensor 5
#   ./infra/attacker.sh hijack --storage-id storage-pt-aveiro-dc1-r02-n01 --malicious-url http://malicious-node.incus:6666
#   ./infra/attacker.sh stolen-key --flood-requests 50
