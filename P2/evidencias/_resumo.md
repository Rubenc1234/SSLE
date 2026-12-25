# Resumo das corridas

Gerado em 2026-12-25T15:00:14. Tempos `_s` = segundos desde o start do meta.txt (alertas Wazuh arredondados; access.log com resolucao de 1 s).
Sufixo `_prom` = estimativa do Prometheus (nao e contagem). Sufixo `_csv` = CSV de graficos/ (janela do rate() por confirmar).
`srv_*` = access.log (contagens exatas; Registry e Ingestion avaliados em separado). `sqlite_*` = copia da base (so com --db). `n/d` = fonte sem dados para esta corrida.

## Fontes

- registry.log: 13736 linhas, 2026-12-24 00:07:24 -> 2026-12-25 14:50:45 UTC
- ingestion.log: 7693 linhas, 2026-12-24 00:08:40 -> 2026-12-25 14:50:50 UTC
- alertas Wazuh (regras 100201, 100211, 100220, 651, 652): 36 unicos; ficheiros cobrem 2026-12-25 13:25:25 -> 2026-12-25 14:50:01 UTC

## normal

| corrida | dur_s | srv_ing_total | srv_leg_200 | srv_leg_5xx | srv_reg_total | sqlite_leg_linhas | w_eventos | cpu_ing_max_csv | p95_max_csv | unique_dev_max_csv | flags |
|---|---|---|---|---|---|---|---|---|---|---|---|
| normal_on_r2 | 120 | 59 | 59 | 0 | 0 | 59 | - | n/d | n/d | n/d | SEM_ATACANTE |
| normal_on_r3_step2 | 120 | 60 | 60 | 0 | 0 | 60 | - | 1.41 | 0.13 | 2 | SEM_ATACANTE |
| normal_on_r3_step4 | 120 | 58 | 58 | 0 | 0 | 58 | - | 3.45 | 0.24 | 2 | SEM_ATACANTE |
| normal_on_r3_step6 | 120 | 60 | 60 | 0 | 0 | 60 | - | 1.37 | 0.182 | 2 | SEM_ATACANTE |
| normal_on_r3_step8 | 120 | 58 | 58 | 0 | 0 | 58 | - | 0.75 | 0.216 | 2 | SEM_ATACANTE |

## dos

| corrida | dur_s | att_pedidos | att_enviados_ing | att_connect_timeout | srv_48_ing | srv_48_ing_200 | sqlite_linhas_48 | bloq_esperado | srv_ing_5xx | srv_primeiro_5xx_s | srv_leg_ing | srv_leg_200 | srv_rajadas_48 | w_eventos | cpu_ing_max_csv | cpu_sto_max_csv | pico_rate_csv | p95_max_csv | flags |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| dos_on_r1 | 84 | 2042 | 2042 | 773 | 1252 | 0 | 0 | 1269 | 0 | nenhum | 60 | 60 | +1..+3s:698; +64..+66s:554 | +4 100201@ing; +7 651@ing; +65 652@ing; +66 100201@ing; +68 651@ing; +127 652@ing | n/d | n/d | n/d | n/d | PROM_ING(-644) |
| dos_on_r2 | 82 | 1524 | 1524 | 748 | 769 | 0 | 0 | 776 | 0 | nenhum | 58 | 58 | +1..+3s:224; +64..+67s:545 | +3 100201@ing; +5 651@ing; +65 652@ing; +67 100201@ing; +69 651@ing; +129 652@ing | n/d | n/d | n/d | n/d | PROM_ING(-110) |
| dos_on_r3_step7 | 83 | 1457 | 1457 | 775 | 670 | 0 | 0 | 682 | 0 | nenhum | 60 | 60 | +0..+2s:452; +64..+65s:218 | +3 100201@ing; +5 651@ing; +64 652@ing; +65 100201@ing; +66 651@ing; +126 652@ing | 1.72 | 1.25 | 5.29 | 0.216 | PROM_ING(-413) |

## botnet

| corrida | dur_s | att_enviados_reg | att_enviados_ing | att_connect_timeout | srv_48_reg | srv_48_ing | bloq_esperado | sqlite_linhas_48 | sqlite_disp_48 | unique_dev_prom | unique_dev_max_csv | reg_posts_prom | razao_reg_prom_log | w_eventos | flags |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| botnet_on_r1 | 40 | 30 | 150 | 60 | 20 | 100 | 120 | 0 | 0 | 2 | n/d | 0 | 0.00 | +3 100211@reg; +5 651@reg; +5 100201@ing; +7 651@ing; +65 652@reg; +67 652@ing | PROM_ING(-101) |
| botnet_on_r2 | 43 | 30 | 150 | 65 | 15 | 100 | 115 | 0 | 0 | 2 | n/d | 0 | 0.00 | +2 100211@reg; +2 651@reg; +6 100201@ing; +8 651@ing; +64 652@reg; +68 652@ing | PROM_ING(-89) |
| botnet_on_r3_step3 | 46 | 30 | 150 | 70 | 10 | 100 | 110 | 0 | 0 | 2 | 2 | 0 | 0.00 | +2 100211@reg; +2 651@reg; +10 100201@ing; +10 651@ing; +64 652@reg; +72 652@ing | PROM_ING(-100) |

## hijack

| corrida | dur_s | srv_ing_total | srv_leg_200 | srv_ing_5xx | srv_primeiro_5xx_s | srv_leg_ultimo_200_s | sqlite_leg_linhas | sqlite_leg_ultima_s | w_100220_s | w_eventos | overwrites_prom | flags |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| hijack_on_r1 | 1 | 36 | 36 | 0 | nenhum | 69 | 36 | 69 | - | - | 0 | - |
| hijack_on_r2 | 1 | 35 | 35 | 0 | nenhum | 68 | 35 | 68 | - | - | 0 | - |
| hijack_on_r3_step1 | 1 | 36 | 36 | 0 | nenhum | 68 | 36 | 68 | - | - | 0 | - |

## Avisos

- SQLite: timestamps de 2026-12-24 00:08:40 a 2026-12-25 14:51:41 (o filtro assume UTC)
- botnet_on_r1: PROM_ING(-101)
- botnet_on_r2: PROM_ING(-89)
- botnet_on_r3_step3: PROM_ING(-100)
- dos_on_r1: PROM_ING(-644)
- dos_on_r2: PROM_ING(-110)
- dos_on_r3_step7: PROM_ING(-413)
- normal_on_r2: SEM_ATACANTE
- normal_on_r3_step2: SEM_ATACANTE
- normal_on_r3_step4: SEM_ATACANTE
- normal_on_r3_step6: SEM_ATACANTE
- normal_on_r3_step8: SEM_ATACANTE
