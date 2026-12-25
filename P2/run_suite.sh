#!/usr/bin/env bash
# Executa a bateria: ataque -> normal -> ... com espaçamento para o Prometheus.
# Uso:
#   ./run_suite.sh              # usa sufixo on_r2
#   ./run_suite.sh off_r2         # usa sufixo off_r2
#   ./run_suite.sh on_r2 30       # sufixo + pausa extra (s) entre passos

set -uo pipefail
ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
RUN_TAG="${1:-on_r2}"
PAUSE_EXTRA="${2:-15}"

RUN_ATTACK="$ROOT_DIR/run_attack.sh"
if [ ! -x "$RUN_ATTACK" ]; then
    echo "[ERRO] $RUN_ATTACK não existe ou não tem permissão de execução"
    exit 1
fi

STEPS=(
    "hijack"
    "normal"
    "botnet"
    "normal"
    "stolen-key"
    "normal"
    "dos"
    "normal"
)

idx=0
total=${#STEPS[@]}

for attack in "${STEPS[@]}"; do
    idx=$((idx + 1))
    step_tag="${RUN_TAG}_step${idx}"
    label="${attack}_${step_tag}"

    echo ""
    echo "============================================================"
    echo " [$idx/$total] A executar: $label"
    echo "============================================================"

    "$RUN_ATTACK" "$attack" "$step_tag"
    rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "[AVISO] Falha em $label (código $rc). A continuar para o próximo passo..."
    fi

    if [ "$idx" -lt "$total" ] && [ "$PAUSE_EXTRA" -gt 0 ]; then
        echo "[*] Pausa de ${PAUSE_EXTRA}s para separar janelas no Prometheus..."
        sleep "$PAUSE_EXTRA"
    fi
done

echo ""
echo "[OK] Bateria concluída para sufixo '$RUN_TAG'."