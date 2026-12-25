#!/usr/bin/env bash
# uso: ./run_attack.sh <dos|botnet|hijack|stolen-key|normal> [run]
#   ex: ./run_attack.sh dos r1

set -uo pipefail
source "$(dirname "$0")/infra/lib.sh"

ATTACK=${1:?uso: $0 <dos|botnet|hijack|stolen-key|normal> [run]}
RUN=${2:-r1}
ATTACKER=attacker-pt-aveiro-dc1-r99-n99
LABEL="${ATTACK}_${RUN}"
OUT="evidencias/$LABEL"
if [ -e "$OUT/meta.txt" ]; then echo "[ERRO] $OUT ja existe"; exit 1; fi
mkdir -p "$OUT"

STOLEN_SENSOR="sensor-pt-aveiro-dc1-r02-n03"

# --- NOVO: garante código atualizado no atacante antes de cada corrida ---
echo "[*] A atualizar o código do atacante..."
if [ "$ATTACK" = "stolen-key" ]; then
    bash "$(dirname "$0")/infra/attacker_setup.sh" --with-stolen-key
else
    bash "$(dirname "$0")/infra/attacker_setup.sh"
fi

# --- NOVO: regista o AUTH_MODE real do sistema, lido do contentor (não assumido) ---
CURRENT_AUTH_MODE=$(incus exec "$INGESTION" -- grep -E '^AUTH_MODE=' /etc/ssle/env | cut -d= -f2)
echo "[*] AUTH_MODE atual do sistema: $CURRENT_AUTH_MODE"

run_attacker() {
    timeout -k 5 100 incus exec "$ATTACKER" -- timeout -k 5 90 env \
        PYTHONPATH=/root \
        REGISTRY_URL="http://$REGISTRY.incus:5050" \
        INGESTION_URL="http://$INGESTION.incus:5001" \
        STORAGE_URL="http://$STORAGE.incus:5002" \
        INGESTION_SERVICE_ID="$INGESTION" \
        SEC_KEYS_DIR="/root/keys" \
        STOLEN_SENSOR_ID="$STOLEN_SENSOR" \
        python3 /root/attacker.py "$@" < /dev/null
}

case "$ATTACK" in
    dos)
        CMD=(run_attacker dos-flood --requests 3000 --concurrency 30 --max-seconds 80) ;;
    botnet)
        CMD=(run_attacker botnet --sensors 30 --requests-per-sensor 5) ;;
    hijack)
        CMD=(run_attacker hijack --storage-id "$STORAGE" \
                  --malicious-url http://malicious-node.incus:6666) ;;
    stolen-key)
        CMD=(run_attacker stolen-key --flood-requests 50) ;;
    normal)
        CMD=(sleep 120) ;;
    *)
        echo "ataque desconhecido: $ATTACK (usa dos, botnet, hijack, stolen-key ou normal)"; exit 1 ;;
esac

# 1) Garantir estado limpo reiniciando os microsserviços
echo "[*] A repor estado limpo (restart dos serviços)..."
for c in "$REGISTRY" "$STORAGE" "$INGESTION"; do
    incus exec "$c" -- systemctl restart ssle
done
sleep 40

# --- NOVO: confirma que os serviços subiram saudáveis antes do ataque ---
echo "[*] A confirmar saúde dos serviços..."
HEALTH_OK=1
declare -A PORTS=( ["$REGISTRY"]=5050 ["$STORAGE"]=5002 ["$INGESTION"]=5001 )
for c in "$REGISTRY" "$STORAGE" "$INGESTION"; do
    if ! incus exec "$c" -- curl -fsS --max-time 3 "http://127.0.0.1:${PORTS[$c]}/health" >/dev/null; then
        echo "[ERRO] $c não respondeu a /health após restart"
        HEALTH_OK=0
    fi
done
if [ "$HEALTH_OK" != 1 ]; then
    echo "[ERRO] estado não saudável antes do ataque; aborta para não gerar dados sem sentido"
    exit 1
fi

# 2) Executar o ataque e cronometrar
START=$(date +%s)
{
    echo "label=$LABEL"
    echo "start=$(date -Is)"
    echo "auth_mode=$CURRENT_AUTH_MODE"
} > "$OUT/meta.txt"

echo "[*] A iniciar execução do ataque: $ATTACK (AUTH_MODE=$CURRENT_AUTH_MODE)"
"${CMD[@]}" 2>&1 | tee "$OUT/attacker_output.txt"

END=$(date +%s)
DUR=$((END - START))
{
    echo "end=$(date -Is)"
    echo "duration_s=$DUR"
} >> "$OUT/meta.txt"

# 3) Aguardar o Prometheus fazer o scrape e recolher a telemetria
sleep 20
case "$ATTACK" in
    dos|normal) W=150; OFFSET=130 ;;
    *)          W=90;  OFFSET=70  ;;
esac
AT=$(( START + OFFSET ))
NOW=$(date +%s)
[ "$NOW" -lt "$(( AT + 5 ))" ] && sleep $(( AT + 5 - NOW ))
echo "at_epoch=$AT" >> "$OUT/meta.txt"
echo "window_s=$W"           >> "$OUT/meta.txt"

echo "[*] A recolher telemetria e métricas pós-ataque..."
python3 monitoring/collect_baseline.py --label "$LABEL" --window "${W}s" --at "$AT" || echo "[ERRO] collect_baseline falhou"

if [ -f "ssle_report_$LABEL.json" ]; then
    mv "ssle_report_$LABEL.json" "$OUT/"
fi

echo "[OK] Teste concluído com sucesso! Evidências guardadas em: $OUT (AUTH_MODE=$CURRENT_AUTH_MODE)"