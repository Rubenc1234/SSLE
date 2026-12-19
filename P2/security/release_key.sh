#!/usr/bin/env bash
# Correr UMA VEZ, fora da VM.
# A chave privada NUNCA vai para o repositório nem para a VM.
# Copiar release_key.pub para o repositório (security/release_key.pub)
set -euo pipefail
OUT=${1:-"$HOME/.ssle-release"}
mkdir -p "$OUT"
ssh-keygen -t ed25519 -N "" -C "ssle-release" -f "$OUT/release_key"
echo "Chave gerada em $OUT/release_key(.pub)"
echo "Guarda a privada fora da VM e fora do git."
echo "Copia só a pública para security/release_key.pub no repositório."
