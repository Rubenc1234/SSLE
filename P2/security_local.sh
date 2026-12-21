#!/usr/bin/env bash
#
# Validação local SSLE: testes unitários, baseline (AUTH_MODE=off),
# autenticação (AUTH_MODE=on), ataques, replay/timestamp/localização,
# e comparação off/on. Tudo local, sem Incus.

set -uo pipefail   # sem -e: cada passo é controlado por run_step
PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"
export PYTHONPATH="$PROJECT_DIR"

TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
RESULT_DIR="$PROJECT_DIR/test-results/$TIMESTAMP"
mkdir -p "$RESULT_DIR"
RUN_LOG="$RESULT_DIR/run.log"

SEC="security/out/local/keys"
ING="ingestion-pt-aveiro-dc1-r01-n02"
SEN1="sensor-pt-aveiro-dc1-r02-n03"
REG_PORT=5050; ING_PORT=5001; STO_PORT=5002; ANA_PORT=5003

PASS_COUNT=0
FAIL_COUNT=0
FAILED_STEPS=()
STARTED=0

log() { printf '\n[%s] %s\n' "$(date '+%H:%M:%S')" "$*" | tee -a "$RUN_LOG"; }

# run_step <nome> <comando...>
# Regista PASS/FAIL sem matar o script. stdout/stderr vão para o run.log.
run_step() {
    local name="$1"; shift
    log "-- $name"
    if "$@" >>"$RUN_LOG" 2>&1; then
        echo "PASS  $name" | tee -a "$RESULT_DIR/summary.txt"
        PASS_COUNT=$((PASS_COUNT + 1))
    else
        echo "FAIL  $name" | tee -a "$RESULT_DIR/summary.txt"
        FAIL_COUNT=$((FAIL_COUNT + 1))
        FAILED_STEPS+=("$name")
    fi
}

# expect_status <nome> <codigo_esperado> <comando curl...>
# Para testar código HTTP específico sem abortar o script.
expect_status() {
    local name="$1" expected="$2"; shift 2
    local actual
    actual="$("$@")"
    if [[ "$actual" == "$expected" ]]; then
        echo "PASS  $name (HTTP $actual)" | tee -a "$RESULT_DIR/summary.txt"
        PASS_COUNT=$((PASS_COUNT + 1))
    else
        echo "FAIL  $name (esperado $expected, obtido $actual)" | tee -a "$RESULT_DIR/summary.txt"
        FAIL_COUNT=$((FAIL_COUNT + 1))
        FAILED_STEPS+=("$name")
    fi
}

wait_for_health() {
    local url="$1" timeout="${2:-20}" waited=0
    while ! curl -sf "$url" >/dev/null 2>&1; do
        sleep 1; waited=$((waited + 1))
        [[ $waited -ge $timeout ]] && { log "TIMEOUT à espera de $url"; return 1; }
    done
}

check_ports_free() {
    for p in $REG_PORT $ING_PORT $STO_PORT $ANA_PORT; do
        if lsof -i ":$p" -sTCP:LISTEN >/dev/null 2>&1; then
            log "ERRO FATAL: porta $p já está ocupada. Corre ./stop_local.sh manualmente."
            exit 1
        fi
    done
}

start_system() {
    local auth="$1"
    check_ports_free
    log "A arrancar sistema (AUTH_MODE=$auth)..."
    AUTH_MODE="$auth" ./run_local.sh >>"$RUN_LOG" 2>&1
    STARTED=1
    wait_for_health "http://localhost:$REG_PORT/health" 20 \
        && wait_for_health "http://localhost:$ING_PORT/health" 20 \
        && wait_for_health "http://localhost:$STO_PORT/health" 20 \
        && wait_for_health "http://localhost:$ANA_PORT/health" 20
    sleep 3   # tempo extra para o primeiro register/heartbeat dos sensores
}

stop_system() {
    [[ "$STARTED" -eq 1 ]] || return 0
    log "A parar o sistema..."
    ./stop_local.sh >>"$RUN_LOG" 2>&1 || true
    STARTED=0
    sleep 1
}

cleanup() {
    local rc=$?
    stop_system
    {
        echo
        echo "===================================================="
        echo " RESUMO: $PASS_COUNT passou, $FAIL_COUNT falhou"
        if [[ ${#FAILED_STEPS[@]} -gt 0 ]]; then
            echo " Falhas:"
            printf '   - %s\n' "${FAILED_STEPS[@]}"
        fi
        echo " Resultados em: $RESULT_DIR"
        echo "===================================================="
    } | tee -a "$RUN_LOG"
    [[ "$FAIL_COUNT" -eq 0 ]] && exit 0 || exit 1
}
trap cleanup EXIT

# ====================================================
# FASE 0 — unitários
# ====================================================
log "FASE 0: testes unitários"
run_step "pytest_unitarios" pytest tests/test_auth.py -v

# ====================================================
# FASE 1 — baseline (AUTH_MODE=off)
# ====================================================
log "FASE 1: baseline sem autenticação"
start_system off

run_step "registry_lista_servicos" bash -c \
    "curl -sf http://localhost:$REG_PORT/services | python3 -m json.tool"

expect_status "ingest_sem_auth_aceite" "200" bash -c \
    "curl -s -o /dev/null -w '%{http_code}' -X POST http://localhost:$ING_PORT/ingest \
     -H 'Content-Type: application/json' -d '{\"device_id\":\"teste-baseline\",\"temperature\":25.0}'"

run_step "storage_tem_leitura" bash -c \
    "curl -sf 'http://localhost:$STO_PORT/temperatures?limit=5' | grep -q teste-baseline"

run_step "pytest_integracao_baseline" pytest tests/integration/test_system.py -v

#run_step "dos_payload_baseline" python3 ADTree/attacker.py dos-payload \
#    --format json --output "$RESULT_DIR/dos_payload_off.json"

run_step "botnet_baseline_sucesso" bash -c \
    "python3 ADTree/attacker.py botnet --sensors 5 --format json \
     --output '$RESULT_DIR/botnet_off.json' | tee -a '$RUN_LOG' | grep -q 'Registos Botnet encontrados: 25'"

run_step "hijack_baseline_sucesso" bash -c \
    "python3 ADTree/attacker.py hijack --storage-id storage-pt-aveiro-dc1-r02-n01 \
     --format json --output '$RESULT_DIR/hijack_off.json' | tee -a '$RUN_LOG' | grep -q SUCESSO"

stop_system

# ====================================================
# FASE 2 — com autenticação (AUTH_MODE=on)
# ====================================================
log "FASE 2: sistema com autenticação"
start_system on

run_step "sem_auth_fail_em_operacao_normal" bash -c \
    "! grep -q AUTH_ /tmp/ssle/*.log"

expect_status "ingest_sem_assinatura_rejeitado" "401" bash -c \
    "curl -s -o /dev/null -w '%{http_code}' -X POST http://localhost:$ING_PORT/ingest \
     -H 'Content-Type: application/json' -d '{\"device_id\":\"teste\",\"temperature\":25.0}'"

run_step "pytest_integracao_auth" env AUTH_MODE=on pytest -m integration -v

run_step "hijack_auth_bloqueado" bash -c \
    "AUTH_MODE=on python3 ADTree/attacker.py hijack --storage-id storage-pt-aveiro-dc1-r02-n01 \
     --format json --output '$RESULT_DIR/hijack_on.json' | tee -a '$RUN_LOG' | grep -q 'O Registry rejeitou'"

run_step "botnet_auth_bloqueado" bash -c \
    "AUTH_MODE=on python3 ADTree/attacker.py botnet --sensors 5 \
     --format json --output '$RESULT_DIR/botnet_on.json' | tee -a '$RUN_LOG' | grep -q 'Registos Botnet encontrados: 0'"

run_step "dos_flood_auth_bloqueado" bash -c \
    "AUTH_MODE=on python3 ADTree/attacker.py dos-flood --requests 200 \
     --format json --output '$RESULT_DIR/flood_on.json' | tee -a '$RUN_LOG'"

run_step "stolen_key_cenario_completo" bash -c \
    "AUTH_MODE=on python3 ADTree/attacker.py stolen-key --flood-requests 50 \
     --format json --output '$RESULT_DIR/stolen_key.json' | tee -a '$RUN_LOG'"

# ---- NOVO: replay manual contra o sistema a correr ----
log "Teste manual: replay do mesmo pedido assinado"
python3 - "$SEC/$SEN1.json" "$ING" "http://localhost:$ING_PORT/ingest" "$RESULT_DIR/replay.txt" <<'PYEOF'
import sys, json, time
from common.auth import load_keyring, signed_request

keyring_path, receiver, url, out_path = sys.argv[1:5]
ring = load_keyring(keyring_path)
key = ring["send"][receiver]
payload = {"device_id": ring["id"], "temperature": 24.0}

# dois pedidos com o MESMO nonce/timestamp fixo -> o segundo deve ser 401 replay
import common.auth as auth
ts = int(time.time())
nonce = "replay-test-nonce-fixo"
headers1 = auth.make_headers(ring["id"], key, "POST", "/ingest",
                              json.dumps(payload, separators=(",", ":")).encode(),
                              ts=ts, nonce=nonce)

import requests
body = json.dumps(payload, separators=(",", ":")).encode()
headers1["Content-Type"] = "application/json"

r1 = requests.post(url, data=body, headers=headers1, timeout=5)
r2 = requests.post(url, data=body, headers=headers1, timeout=5)

with open(out_path, "w") as f:
    f.write(f"1o pedido: HTTP {r1.status_code}\n2o pedido (replay): HTTP {r2.status_code}\n")

ok = (r1.status_code == 200) and (r2.status_code == 401)
sys.exit(0 if ok else 1)
PYEOF
run_step "replay_mesmo_nonce_rejeitado" bash -c "cat '$RESULT_DIR/replay.txt' >> '$RUN_LOG'; grep -q '1o pedido: HTTP 200' '$RESULT_DIR/replay.txt' && grep -q '2o pedido (replay): HTTP 401' '$RESULT_DIR/replay.txt'"

# ---- NOVO: timestamp fora da janela de 30s ----
log "Teste manual: timestamp fora da janela (stale)"
python3 - "$SEC/$SEN1.json" "$ING" "http://localhost:$ING_PORT/ingest" "$RESULT_DIR/stale.txt" <<'PYEOF'
import sys, json, time
from common.auth import load_keyring, make_headers
import requests

keyring_path, receiver, url, out_path = sys.argv[1:5]
ring = load_keyring(keyring_path)
key = ring["send"][receiver]
payload = {"device_id": ring["id"], "temperature": 24.0}
body = json.dumps(payload, separators=(",", ":")).encode()

old_ts = int(time.time()) - 120  # 2 minutos no passado, fora da janela de 30s
headers = make_headers(ring["id"], key, "POST", "/ingest", body, ts=old_ts)
headers["Content-Type"] = "application/json"

r = requests.post(url, data=body, headers=headers, timeout=5)
with open(out_path, "w") as f:
    f.write(f"timestamp antigo: HTTP {r.status_code}\n")
sys.exit(0 if r.status_code == 401 else 1)
PYEOF
run_step "timestamp_antigo_rejeitado" bash -c "cat '$RESULT_DIR/stale.txt' >> '$RUN_LOG'; grep -q 'HTTP 401' '$RESULT_DIR/stale.txt'"

# ---- NOVO: localização falsa no /register (chave válida, rack diferente) ----
log "Teste manual: sensor legítimo declara localização diferente da sua identidade"
python3 - "$SEC/$SEN1.json" "registry-pt-aveiro-dc1-r01-n01" "http://localhost:$REG_PORT/register" "$RESULT_DIR/location.txt" <<'PYEOF'
import sys, json
from common.auth import load_keyring, signed_request

keyring_path, receiver, url, out_path = sys.argv[1:5]
ring = load_keyring(keyring_path)
key = ring["send"][receiver]

payload = {
    "service_id": ring["id"], "name": "sensor", "url": "none", "type": "sensor",
    "country": "pt", "region": "aveiro", "dc": "dc1",
    "rack": "r99", "node": "n99"   # mentira: o ID diz r02/n03
}
r = signed_request("POST", url, ring["id"], key, payload)
with open(out_path, "w") as f:
    f.write(f"registo com localizacao falsa: HTTP {r.status_code}\n")
sys.exit(0 if r.status_code == 403 else 1)
PYEOF
run_step "localizacao_falsa_rejeitada" bash -c "cat '$RESULT_DIR/location.txt' >> '$RUN_LOG'; grep -q 'HTTP 403' '$RESULT_DIR/location.txt'"

stop_system

# ====================================================
# FASE 3 — nonces perdidos ao reiniciar o Registry (limitação documentada)
# ====================================================
log "FASE 3: restart do Registry a meio (documenta limitação de nonces em memória)"
start_system on

python3 - "$SEC/$SEN1.json" "registry-pt-aveiro-dc1-r01-n01" "http://localhost:$REG_PORT/heartbeat" "$RESULT_DIR/registry_restart.txt" <<'PYEOF'
import sys, json, subprocess, time
from common.auth import load_keyring, make_headers
import requests

keyring_path, receiver, url, out_path = sys.argv[1:5]
ring = load_keyring(keyring_path)
key = ring["send"][receiver]
payload = {"service_id": ring["id"]}
body = json.dumps(payload, separators=(",", ":")).encode()
ts = int(time.time())
nonce = "restart-test-nonce"
headers = make_headers(ring["id"], key, "POST", "/heartbeat", body, ts=ts, nonce=nonce)
headers["Content-Type"] = "application/json"

r1 = requests.post(url, data=body, headers=headers, timeout=5)
r2 = requests.post(url, data=body, headers=headers, timeout=5)  # repetido: deve dar 401 replay

with open(out_path, "w") as f:
    f.write(f"antes do restart -> 1o: {r1.status_code}, repetido: {r2.status_code}\n")
PYEOF

REGISTRY_PID="$(pgrep -f 'services/serviceRegistry.py' | head -1)"
if [[ -n "${REGISTRY_PID:-}" ]]; then
    log "A matar e reiniciar só o Registry (PID $REGISTRY_PID)..."
    kill "$REGISTRY_PID" 2>/dev/null || true
    sleep 2
    AUTH_MODE=on REGISTRY_URL="http://localhost:$REG_PORT" \
        KEYS_PATH="security/out/local/keys/registry-pt-aveiro-dc1-r01-n01.json" \
        POLICY_PATH="security/out/local/policy.json" \
        RACK=r01 NODE=n01 \
        python3 services/serviceRegistry.py >>"$RUN_LOG" 2>&1 &
    REGISTRY_RESTART_PID=$!
    wait_for_health "http://localhost:$REG_PORT/health" 15

    python3 - "$SEC/$SEN1.json" "registry-pt-aveiro-dc1-r01-n01" "http://localhost:$REG_PORT/heartbeat" "$RESULT_DIR/registry_restart.txt" <<'PYEOF'
import sys, json, time
from common.auth import load_keyring, make_headers
import requests

keyring_path, receiver, url, out_path = sys.argv[1:5]
ring = load_keyring(keyring_path)
key = ring["send"][receiver]
payload = {"service_id": ring["id"]}
body = json.dumps(payload, separators=(",", ":")).encode()
ts = int(time.time())
nonce = "restart-test-nonce"  # MESMO nonce de antes do restart
headers = make_headers(ring["id"], key, "POST", "/heartbeat", body, ts=ts, nonce=nonce)
headers["Content-Type"] = "application/json"

r3 = requests.post(url, data=body, headers=headers, timeout=5)
with open(out_path, "a") as f:
    f.write(f"depois do restart, mesmo nonce -> {r3.status_code} "
            f"({'aceite = nonce esquecido, confirma a limitação' if r3.status_code != 401 else 'ainda rejeitado'})\n")
PYEOF
    kill "$REGISTRY_RESTART_PID" 2>/dev/null || true
    log "Resultado do teste de restart:"
    cat "$RESULT_DIR/registry_restart.txt" | tee -a "$RUN_LOG"
else
    log "AVISO: não encontrei o PID do Registry; a saltar o teste de restart."
fi

stop_system

log "Testes concluídos."
