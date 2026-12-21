#!/usr/bin/env bash
set -u
cd "$(dirname "$0")"
./stop_local.sh 2>/dev/null          # limpa execução anterior
export PYTHONPATH=. PYTHONUNBUFFERED=1
LOGS=/tmp/ssle; rm -rf $LOGS; mkdir -p $LOGS/storage

REG=registry-pt-aveiro-dc1-r01-n01
ING=ingestion-pt-aveiro-dc1-r01-n02
STO=storage-pt-aveiro-dc1-r02-n01
ANA=analytics-pt-aveiro-dc1-r02-n02
SEN1=sensor-pt-aveiro-dc1-r02-n03
SEN2=sensor-pt-aveiro-dc1-r03-n01
export REGISTRY_URL=http://localhost:5050

export AUTH_MODE=${AUTH_MODE:-off}
SEC=$PWD/security/out/local
[ "$AUTH_MODE" = "on" ] && { [ -d "$SEC" ] || python3 security/gen_keys.py --env local; }

# start <nome-do-log> VAR=valor ... python3 ficheiro.py
start() {
  local name=$1; shift
  env "$@" > "$LOGS/$name.log" 2>&1 &
  echo $! >> "$LOGS/pids"
}

start registry RACK=r01 NODE=n01 \
  "KEYS_PATH=$SEC/keys/$REG.json" \
  "POLICY_PATH=$SEC/policy.json" \
  python3 services/serviceRegistry.py

sleep 2

start storage SERVICE_NAME=storage-service SERVICE_ID=$STO \
  SERVICE_URL=http://localhost:5002 SERVICE_TYPE=storage \
  RACK=r02 NODE=n01 "DB_PATH=$LOGS/storage/temp_data.db" \
  "KEYS_PATH=$SEC/keys/$STO.json" \
  python3 services/storageService.py

start ingestion SERVICE_NAME=ingestion-service SERVICE_ID=$ING \
  SERVICE_URL=http://localhost:5001 SERVICE_TYPE=ingestion \
  RACK=r01 NODE=n02 \
  "KEYS_PATH=$SEC/keys/$ING.json" \
  python3 services/ingestionService.py

start analytics SERVICE_NAME=analytics-service SERVICE_ID=$ANA \
  SERVICE_URL=http://localhost:5003 SERVICE_TYPE=analytics \
  RACK=r02 NODE=n02 \
  "KEYS_PATH=$SEC/keys/$ANA.json" \
  python3 services/analyticsService.py

start sensor1 DEVICE_ID=$SEN1 RACK=r02 NODE=n03 \
  "KEYS_PATH=$SEC/keys/$SEN1.json" \
  python3 services/temperature.py

start sensor2 DEVICE_ID=$SEN2 RACK=r03 NODE=n01 \
  "KEYS_PATH=$SEC/keys/$SEN2.json" \
  python3 services/temperature.py

echo "A correr. Logs em $LOGS. PIDs: $(tr '\n' ' ' < $LOGS/pids)"
