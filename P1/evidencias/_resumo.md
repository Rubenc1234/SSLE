# Resumo das corridas

Gerado em 2026-11-20T23:05:04. Tempos `_s` = segundos desde o start do meta.txt (alertas Wazuh arredondados; access.log com resolucao de 1 s).
Sufixo `_prom` = estimativa do Prometheus (nao e contagem). Sufixo `_csv` = CSV de graficos/ (janela do rate() por confirmar).
`srv_*` = access.log (contagens exatas; Registry e Ingestion avaliados em separado). `sqlite_*` = copia da base (so com --db). `n/d` = fonte sem dados para esta corrida.

## Fontes

- registry.log: 107743 linhas, 2026-11-12 23:24:15 -> 2026-11-16 11:00:29 UTC
- ingestion.log: 71643 linhas, 2026-11-06 18:55:57 -> 2026-11-16 11:00:27 UTC
- alertas Wazuh (regras 100201, 100211, 100220, 651, 652): 85 unicos; ficheiros cobrem 2026-11-13 16:42:27 -> 2026-11-15 22:51:31 UTC

## normal

| corrida | dur_s | srv_ing_total | srv_leg_200 | srv_leg_5xx | srv_reg_total | sqlite_leg_linhas | w_eventos | cpu_ing_max_csv | p95_max_csv | unique_dev_max_csv | flags |
|---|---|---|---|---|---|---|---|---|---|---|---|
| normal_r2 | 120 | 59 | 59 | 0 | 0 | 59 | - | 0.45 | 0.097 | 2 | AT_CALCULADO META_JANELA=140(usada 150) SEM_ATACANTE |

## hijack

| corrida | dur_s | srv_ing_total | srv_leg_200 | srv_ing_5xx | srv_primeiro_5xx_s | srv_leg_ultimo_200_s | sqlite_leg_linhas | sqlite_leg_ultima_s | w_100220_s | w_eventos | overwrites_prom | flags |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| hijack_r1 | 0 | 22 | 8 | 14 | 2 | -3 | 8 | -3 | - | - | 1 | AT_CALCULADO META_JANELA=60(usada 90) SEM_LOG_REG PROM_ING(-10) |
| hijack_r2 | 0 | 22 | 8 | 14 | 4 | -1 | 8 | -1 | - | - | 1 | AT_CALCULADO META_JANELA=60(usada 90) PROM_ING(-5) |
| hijack_wazuh_r1 | 0 | 22 | 8 | 14 | 2 | -2 | 8 | -2 | +1 | +1 100220@reg | 1 | AT_CALCULADO LABEL_DIFERE(hijack_wazuh_test) META_JANELA=60(usada 90) |
| hijack_wazuh_r2 | 0 | 22 | 8 | 14 | 1 | 0 | 8 | -1 | +1 | +1 100220@reg | 1 | PROM_ING(-6) |
| hijack_wazuh_r3 | 1 | 24 | 11 | 13 | 7 | 5 | 11 | 5 | +3 | +3 100220@reg | 1 | PROM_ING(-8) |

## Avisos

- SQLite: timestamps de 2026-11-06 18:55:57 a 2026-11-19 20:12:49 (o filtro assume UTC)
- hijack_r1: AT_CALCULADO META_JANELA=60(usada 90) SEM_LOG_REG PROM_ING(-10)
- hijack_r2: AT_CALCULADO META_JANELA=60(usada 90) PROM_ING(-5)
- hijack_wazuh_r1: AT_CALCULADO LABEL_DIFERE(hijack_wazuh_test) META_JANELA=60(usada 90)
- hijack_wazuh_r2: PROM_ING(-6)
- hijack_wazuh_r3: PROM_ING(-8)
- normal_r2: AT_CALCULADO META_JANELA=140(usada 150) SEM_ATACANTE
