# SSLE, Projeto 1: monitorização e resposta a ameaças num sistema SOA

Projeto 1 de Segurança em Sistemas de Larga Escala (Universidade de Aveiro).
Autor: Rúben Costa (114190).

O repositório contém um sistema de recolha de temperaturas orientado a serviços (contentores Incus numa só VM), monitorizado por Prometheus e Wazuh, e as experiências de três ameaças, cada uma com e sem mitigação:

| Ameaça | Descrição | Resposta implementada |
|---|---|---|
| DoS (*flood*) | 3000 `POST /ingest` de um só IP | Wazuh 100201 + `firewall-drop` de 60 s |
| Botnet | 30 sensores falsos (30 registos e 150 leituras) | Wazuh 100211 (Registry) e 100201 (Ingestion) + `firewall-drop` |
| *Registry Hijacking* | `POST /register` com o `service_id` do Storage e um URL malicioso | Só deteção (Wazuh 100220); sem bloqueio, por decisão (ver relatório, 5.4) |

Os ataques servem apenas para o laboratório e foram executados exclusivamente contra os contentores deste ambiente (`10.255.255.0/24`).

## Arquitetura

Todos os contentores correm na mesma VM (`ssle-vm`, Ubuntu, 4 CPUs, 7,6 GiB), na bridge `incus-default`. A topologia por racks e nós é lógica (o nome do contentor codifica `<tipo>-<país>-<região>-<dc>-<rack>-<nó>`).

| Componente | Contentor | Porta | IP à data das experiências |
|---|---|---|---|
| Registry | `registry-pt-aveiro-dc1-r01-n01` | 5050 | 10.255.255.216 |
| Ingestion | `ingestion-pt-aveiro-dc1-r01-n02` | 5001 | 10.255.255.215 |
| Storage (SQLite) | `storage-pt-aveiro-dc1-r02-n01` | 5002 | 10.255.255.34 |
| Analytics | `analytics-pt-aveiro-dc1-r02-n02` | 5003 | 10.255.255.76 |
| Sensores (2) | `sensor-pt-aveiro-dc1-r02-n03`, `sensor-pt-aveiro-dc1-r03-n01` | n/a | 10.255.255.222, 10.255.255.77 |
| Atacante | `attacker-pt-aveiro-dc1-r99-n99` | n/a | 10.255.255.48 |
| Prometheus | `prometheus-container` | 9090 | 10.255.255.27 |
| Wazuh 4.14.10 | `wazuh-container` | n/a | 10.255.255.33 |

- **Prometheus:** recolhe os quatro serviços Flask a cada 15 s (job `ssle-services`) e o Incus Exporter a cada 5 s (job `incus`).
- **Incus Exporter** (`monitoring/incus_exporter.py`): corre no anfitrião (`10.255.255.1:9101`) e exporta CPU (percentagem de um núcleo), memória e processos de cinco contentores (Registry, Ingestion, Storage, Analytics e Prometheus). É lançado à mão; se não estiver a correr, o CPU e a RAM ficam vazios.
- **Wazuh:** agentes só no Registry (001) e no Ingestion (002). O Storage não tem agente.

Scripts em `monitoring/`:

| Script | Função |
|---|---|
| `incus_exporter.py` | Exporter Flask de CPU, memória e processos dos contentores |
| `collect_baseline.py` | Consulta o Prometheus e escreve `ssle_report_<label>.json` (CPU, RAM, pedidos, p95, métricas de negócio) |
| `count_by_ip.py` | Conta `POST /register` e `POST /ingest` por IP, URL e estado num `access.log`: `count_by_ip.py <log> <at_epoch> <janela_s> [--events]` |
| `verify.py` | Cruza atacante, `access.log` e Prometheus por corrida (escreve `evidencias/_verificacao.txt`, anterior ao `_resumo`) |
| `resumo_corridas.py` | Junta todas as fontes (e a SQLite, com `--db`) numa linha por corrida: `evidencias/_resumo.csv` e `_resumo.md` |
| `graficos.py` | PNG e CSV por corrida e figuras compostas (`--compor`) |

## Como correr

Em cada terminal novo, a partir de `P1/`:

```bash
source .venv/bin/activate
source infra/lib.sh     # define $REGISTRY, $INGESTION, ...; sem isto os comandos dão "Instance not found"
```

Dependências Python usadas pelos scripts: `requests`, `matplotlib` (gráficos), `flask` e `prometheus_client` (exporter).

**Antes de cada corrida:**

```bash
python3 monitoring/incus_exporter.py   # exporter a correr
```

**Uma corrida:**

```bash
./run_attack.sh <dos|botnet|hijack|normal> <run>
```

O script reinicia o Registry, o Storage e o Ingestion e espera 40 s; corre o ataque; e recolhe as métricas do Prometheus com janela de 150 s (`dos` e `normal`, a acabar 130 s depois do início) ou de 90 s (`botnet` e `hijack`, a acabar 70 s depois do início). Recusa pastas de `evidencias/` que já existam.

- **DoS:** 3000 pedidos, concorrência 30, limite de 80 s.
- **Botnet:** 30 sensores falsos, 5 leituras cada.
- **Hijack:** um `POST /register` com o `service_id` do Storage e o URL `http://malicious-node.incus:6666`.

O PoC está em `ADTree/attacker.py` (modos `dos-flood`, `dos-payload`, `botnet`, `hijack` e `all`). O modo `dos-payload` está implementado, mas não foi executado nem avaliado.

**Reproduzir a análise:**

```bash
python3 monitoring/resumo_corridas.py --arquivo --db evidencias/_db/temp_data.db
python3 monitoring/graficos.py --compor dos botnet --rate 30s
python3 monitoring/graficos.py --compor hijack --rate 30s --sem-5xx
```

## Evidências (`evidencias/`)

Cada corrida tem a sua pasta `<ameaça>_<run>/` com `meta.txt` (início, fim, duração e, nas mais recentes, `at_epoch`), `attacker_output.txt` e `ssle_report_w90.json` ou `ssle_report_w150.json` (relatório do Prometheus).

| Pasta | Conteúdo |
|---|---|
| `normal_r1..r3`, `normal_wazuh_r1` | Baseline, sem e com o Wazuh a correr |
| `dos_r1`, `dos_r2` | DoS sem mitigação |
| `dos_wazuh_test` | DoS com o Wazuh só em deteção, sem bloqueio |
| `dos_wazuh_ar_r1..r3` | DoS com `firewall-drop` |
| `botnet_r1`, `botnet_r2` | Botnet sem mitigação |
| `botnet_wazuh_test` | Botnet com o Wazuh só em deteção |
| `botnet_wazuh_ar_a_r1` | Botnet com a regra 100201 apenas (A) |
| `botnet_wazuh_ar_ab_r1..r3` | Botnet com as regras 100211 e 100201 (A+B) |
| `hijack_r1`, `hijack_r2` | Hijack sem Wazuh |
| `hijack_wazuh_r1..r3` | Hijack com deteção (regra 100220) |
| `_logs/` | `access.log` do Registry e do Ingestion (`registry.log`, `ingestion.log`) e logs das baterias |
| `_wazuh/` | Alertas do manager (`2026/Nov/ossec-alerts-13..15.json` e `alerts_15nov_atual.json`) |
| `_db/` | Cópia da base SQLite do Storage |
| `_arquivo/` | Corridas excluídas: três da primeira tentativa do batch |
| `_invalidas/` | Corridas excluídas: três de DoS sem output do atacante |
| `_resumo.csv`, `_resumo.md` | Uma linha por corrida, com a origem de cada coluna |

## Onde está cada número do relatório

| Número | Fonte |
|---|---|
| Pedidos enviados e erros (`ConnectTimeout`, `ReadTimeout`) | `attacker_output.txt` |
| Pedidos vistos pelo servidor (contagens exatas) | `_logs/*.log` (com `count_by_ip.py` ou `resumo_corridas.py`) |
| Linhas falsas inseridas | `_db/temp_data.db` |
| Alertas e bloqueios do Wazuh | `_wazuh/` |
| CPU, RAM, taxas e p95 | `ssle_report_w*.json` e `graficos/<corrida>/*.csv` |
| Tudo junto, por corrida | `_resumo.md` e `_resumo.csv` |

Os valores do Prometheus (`rate()`, `increase()`, p95) são estimativas e nunca se usam como contagens; os enviesamentos estão descritos no relatório (5.1). Os CSV de `graficos/<corrida>/` usam por omissão `--rate 1m`; as figuras compostas do relatório usam `--rate 30s`.

## Configuração do Wazuh e do Prometheus (`config/`)

- `/var/ossec/etc/rules/local_rules.xml`: regras `100200`/`100201` (≥100 `POST /ingest` em 10 s do mesmo IP, `ignore=30`), `100210`/`100211` (≥10 `POST /register` em 30 s do mesmo IP, `ignore=30`) e `100220` (nível 12, sobre `REGISTRY_OVERWRITE`).
- `/var/ossec/etc/decoders/local_decoder.xml`: decoders `ssle-access` e `ssle-registry-overwrite`.
- `/var/ossec/etc/ossec.conf`: `firewall-drop`, `location=local`, `timeout=60`, para as regras 100201 e 100211 (a 100220 não tem resposta ativa).

## Notas operacionais

- `infra/deploy.sh` apaga e recria o contentor, e perde o agente Wazuh: não usar para atualizar código. Usar `incus file push` e `systemctl restart ssle` no contentor.
- O `/tmp` da VM perde-se num reboot, por isso os logs usados estão copiados em `evidencias/_logs`.

## Limitações

Uma só VM e um só IP atacante (ataques distribuídos não avaliados); *n* de 2 a 3 por cenário; limiares do Wazuh por IP; Registry sem autenticação, único e em memória; Ingestion sem validação do `device_id`; Storage sem agente Wazuh; exporter iniciado à mão. Mais detalhe no relatório (secções 3, 4 e 7).

## Utilização de IA

Foram usadas ferramentas de inteligência artificial como apoio à escrita dos scripts auxiliares e à revisão do relatório, nomeadamente à verificação de afirmações contra os resultados. As experiências, as decisões de desenho e as conclusões são da responsabilidade do autor.