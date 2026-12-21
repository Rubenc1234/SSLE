#!/usr/bin/env bash
set -euo pipefail

CONTAINER_NAME="attacker-pt-aveiro-dc1-r99-n99"
IMAGE="ssle-base"

echo "[+] A verificar se o contentor $CONTAINER_NAME já existe..."
if incus info "$CONTAINER_NAME" >/dev/null 2>&1; then
    STATE=$(incus list "$CONTAINER_NAME" --format csv -c s)
    if [ "$STATE" = "RUNNING" ]; then
        echo "[+] Contentor já existe e está a correr. A reiniciar..."
        incus restart "$CONTAINER_NAME"
    else
        echo "[+] Contentor já existe mas está parado. A iniciar..."
        incus start "$CONTAINER_NAME"
    fi
    incus exec "$CONTAINER_NAME" -- systemctl is-system-running --wait >/dev/null 2>&1 || true
else
    echo "[+] A criar o contentor do atacante a partir de $IMAGE..."
    incus launch "$IMAGE" "$CONTAINER_NAME"
    incus exec "$CONTAINER_NAME" -- systemctl is-system-running --wait >/dev/null 2>&1 || true
fi

echo "[+] Contentor do atacante pronto a ser utilizado!"