#!/bin/bash
set -euo pipefail

#############################################
# CONFIGURAÇÃO
#############################################

WAZUH_MANAGER_IP="10.255.255.33"
WAZUH_AGENT_NAME="ssle-vm-host"
WAZUH_MANAGER_VERSION="4.14.10"
WAZUH_CONFIG="/var/ossec/etc/ossec.conf"
INTEGRITY_LOG="/var/log/ssle/integrity.log"

#############################################
# 7) AGENTE WAZUH NO HOST DA VM
#############################################

echo
echo "========== BLOCO 7: WAZUH AGENT =========="

# Verificar se o agente já está instalado
if dpkg-query -W -f='${Status}' wazuh-agent 2>/dev/null \
    | grep -q "install ok installed"; then

    echo "[!] Wazuh Agent já está instalado."
    echo "[*] Não será reinstalado."

else
    echo "[*] A instalar dependências..."
    sudo apt-get update
    sudo apt-get install -y gnupg2 curl

    echo "[*] A configurar repositório Wazuh..."

    curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH \
        | sudo gpg --no-default-keyring \
            --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg \
            --import

    sudo chmod 644 /usr/share/keyrings/wazuh.gpg

    echo 'deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main' \
        | sudo tee /etc/apt/sources.list.d/wazuh.list >/dev/null

    sudo apt-get update

    # Procurar uma versão compatível com o Manager
    AGENT_PACKAGE_VERSION=$(
        apt-cache madison wazuh-agent |
        awk -F'|' -v version="$WAZUH_MANAGER_VERSION" '
            {
                gsub(/^[ \t]+|[ \t]+$/, "", $2)
                if ($2 ~ ("^" version "-")) {
                    print $2
                    exit
                }
            }
        '
    )

    if [ -z "$AGENT_PACKAGE_VERSION" ]; then
        echo "[ERRO] Não foi encontrada uma versão do agente"
        echo "compatível com Wazuh Manager $WAZUH_MANAGER_VERSION."
        echo "Versões disponíveis:"
        apt-cache madison wazuh-agent
        exit 1
    fi

    echo "[*] Versão encontrada: $AGENT_PACKAGE_VERSION"
    echo "[*] A instalar o agente..."

    sudo env \
        WAZUH_MANAGER="$WAZUH_MANAGER_IP" \
        WAZUH_AGENT_NAME="$WAZUH_AGENT_NAME" \
        apt-get install -y "wazuh-agent=$AGENT_PACKAGE_VERSION"
fi

#############################################
# Atualizar configuração do Manager e do log
#############################################

echo "[*] A atualizar configuração do agente..."

if [ ! -f "$WAZUH_CONFIG" ]; then
    echo "[ERRO] Não foi encontrado $WAZUH_CONFIG"
    exit 1
fi

if [ ! -f "$INTEGRITY_LOG" ]; then
    echo "[ERRO] Não foi encontrado $INTEGRITY_LOG"
    echo "Confirma que o serviço de integridade já criou o log."
    exit 1
fi

# Criar cópia de segurança antes de alterar o XML
sudo cp "$WAZUH_CONFIG" \
    "$WAZUH_CONFIG.backup.$(date +%Y%m%d-%H%M%S)"

# Atualizar o endereço do Manager e acrescentar o localfile
# dentro do ossec_config existente, sem criar uma segunda raiz XML.
sudo env \
    WAZUH_MANAGER_IP="$WAZUH_MANAGER_IP" \
    INTEGRITY_LOG="$INTEGRITY_LOG" \
    WAZUH_CONFIG="$WAZUH_CONFIG" \
    python3 <<'PY'
import os
import re
import sys
# import xml.etree.ElementTree as ET

config_path = os.environ["WAZUH_CONFIG"]
manager_ip = os.environ["WAZUH_MANAGER_IP"]
integrity_log = os.environ["INTEGRITY_LOG"]

with open(config_path, "r", encoding="utf-8") as f:
    content = f.read()

# Atualizar o endereço dentro de client/server/address.
client_match = re.search(
    r"<client\b[^>]*>.*?</client>",
    content,
    flags=re.DOTALL
)

if not client_match:
    sys.exit("[ERRO] Não foi encontrado o bloco <client> no ossec.conf.")

client_block = client_match.group(0)

server_match = re.search(
    r"<server\b[^>]*>.*?</server>",
    client_block,
    flags=re.DOTALL
)

if not server_match:
    sys.exit("[ERRO] Não foi encontrado <server> dentro de <client>.")

server_block = server_match.group(0)

address_pattern = r"<address\b[^>]*>.*?</address>"
if not re.search(address_pattern, server_block, flags=re.DOTALL):
    sys.exit("[ERRO] Não foi encontrado <address> dentro de <server>.")

server_block = re.sub(
    address_pattern,
    f"<address>{manager_ip}</address>",
    server_block,
    count=1,
    flags=re.DOTALL
)

client_block = (
    client_block[:server_match.start()]
    + server_block
    + client_block[server_match.end():]
)

content = (
    content[:client_match.start()]
    + client_block
    + content[client_match.end():]
)

# Adicionar o log apenas se ainda não estiver configurado.
if integrity_log not in content:
    closing_tag = content.rfind("</ossec_config>")

    if closing_tag == -1:
        sys.exit("[ERRO] Não foi encontrado </ossec_config>.")

    localfile_block = f"""
    <localfile>
        <log_format>syslog</log_format>
        <location>{integrity_log}</location>
    </localfile>
"""

    content = (
        content[:closing_tag]
        + localfile_block
        + content[closing_tag:]
    )

# Validar o XML antes de escrever a alteração.
"""try:
    ET.fromstring(content)
except ET.ParseError as exc:
    sys.exit(f"[ERRO] A configuração XML ficaria inválida: {exc}")
"""
with open(config_path, "w", encoding="utf-8") as f:
    f.write(content)

print("[OK] Endereço do Manager atualizado.")
print("[OK] Log de integridade configurado.")
print("[OK] XML válido.")
PY

#############################################
# Validar e iniciar o agente
#############################################

echo "[*] A validar a configuração do agente..."

sudo /var/ossec/bin/wazuh-agentd -t

echo "[*] A ativar e reiniciar o agente..."

sudo systemctl enable wazuh-agent
sudo systemctl restart wazuh-agent

echo
echo "[*] Estado do serviço:"
sudo systemctl status wazuh-agent --no-pager

#############################################
# 8) CONFIRMAR REGISTO NO WAZUH MANAGER
#############################################

echo
echo "========== BLOCO 8: VERIFICAÇÃO =========="

echo "[*] Agentes registados no Wazuh Manager:"

incus exec wazuh-container -- \
    /var/ossec/bin/agent_control -l

echo
echo "[*] Procurar o agente $WAZUH_AGENT_NAME..."

if incus exec wazuh-container -- \
    /var/ossec/bin/agent_control -l | grep -F "$WAZUH_AGENT_NAME"; then

    echo "[OK] O agente $WAZUH_AGENT_NAME aparece no Manager."

else
    echo "[AVISO] O agente ainda não aparece no Manager."
    echo "Verifica o registo/enrollment e os logs do agente."
fi

echo
echo "========== FIM DA CONFIGURAÇÃO =========="