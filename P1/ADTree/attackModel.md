### Modelo de atacante (*threat model*)

#### Perfil e posição na rede

No contexto experimental avaliado, o atacante é executado num único contentor Incus (`attacker-pt-aveiro-dc1-r99-n99`, com endereço IP `10.255.255.48`) ligado à rede `10.255.255.0/24` (`incus-default`), partilhada pelos serviços da arquitetura SOA. Embora não possua privilégios administrativos sobre o anfitrião nem gestão global do Incus, encontra-se no mesmo domínio de rede interna e dispõe de acesso HTTP direto aos endpoints acessíveis dos serviços.

Assume-se que o atacante conhece os nomes dos contentores/serviços, os endereços IP, as portas expostas e a topologia básica da arquitetura.

#### Contexto tecnológico e fronteira de confiança

A arquitetura integra os serviços Registry (`5050`), Ingestion (`5001`), Storage (`5002`, com base de dados SQLite) e Analytics (`5003`), implementados em Python/Flask em contentores Incus individuais, além de sensores que não expõem servidor HTTP e enviam leituras de temperatura.

As comunicações ocorrem por HTTP (sem TLS) sobre a bridge `incus-default`. A partilha desta rede interna constitui uma fronteira de confiança crítica: qualquer contentor nela ligado pode interagir com endpoints internos abertos na ausência de autenticação, autorização ou segmentação adicional.

#### Capacidades do atacante

No âmbito do modelo e das experiências realizadas, considera-se que o atacante pode:

- Enviar pedidos HTTP para os endpoints acessíveis, tendo sido experimentalmente demonstrada a consulta de `/temperatures` e `/services/<nome>` e a escrita em `/register` e `/ingest`.
- Utilizar nomes de serviços, endereços IP e portas da rede interna.
- Explorar a ausência de autenticação em `/register`, `/heartbeat` e nos endpoints de leitura, bem como a inexistência de *rate limiting* aplicacional ou validação de `device_id` contra sensores registados.
- Enviar um `source_ip` arbitrário no corpo do pedido, sabendo que em `POST /ingest` o Ingestion ignora esse valor e preenche `source_ip` com `request.remote_addr`.
- Gerar tráfego elevado para `POST /ingest` (cenários com *payloads* de grande dimensão não foram testados).
- Registar identidades falsas via `POST /register` e sobrescrever o URL de um `service_id` existente para tentar redirecionar a descoberta de serviços.

Cenários com múltiplos atacantes ou múltiplos IPs de origem não foram testados no protótipo.

#### Limitações do atacante

Para delimitar o âmbito da análise, assume-se que o atacante:

- Não possui privilégios de `root` no anfitrião que aloja os contentores.
- Não possui acesso administrativo ao *daemon* ou à gestão global do Incus.
- Não possui acesso direto aos ficheiros, logs ou bases de dados internas dos restantes contentores.
- Não executou código dentro dos processos dos serviços.
- Não possui acesso físico à infraestrutura.

#### Ativos a proteger

Os principais ativos da arquitetura são:

- **Disponibilidade dos serviços:** assegurar o funcionamento contínuo dos serviços Ingestion, Storage, Analytics e Registry.
- **Integridade dos dados:** garantir que as leituras de temperatura armazenadas na SQLite correspondem a medições legítimas e não são adulteradas ou contaminadas por dados falsos.
- **Autenticidade dos serviços:** garantir que os registos no Registry correspondem a serviços legítimos e que a descoberta não é manipulada.
- **Confiabilidade dos resultados analíticos:** assegurar que os resultados produzidos pelo Analytics refletem dados legítimos e consistentes.

#### Objetivos do atacante e mapeamento CIA / STRIDE

Os cenários de ataque avaliados visam comprometer as seguintes propriedades de segurança:

- **Ramo A — Disponibilidade (*DoS Flood*):** sobrecarregar o endpoint `POST /ingest` do Ingestion a partir de `10.255.255.48` (nó `A1`), propagando carga ao Storage e degradando o serviço. 
- **Ramo B — Integridade (*Botnet* de sensores falsos):** registar sensores falsos via `POST /register` (`bot-sensor-aveiro-XXX`, nó `B1`) e/ou injetar leituras falsas via `POST /ingest` na base de dados SQLite (nó `B2`, independente de `B1` por o Ingestion aceitar `device_id` não registados), contaminando os dados e os resultados analíticos.
- **Ramo C — Autenticidade (*Registry Hijacking*):** comprometer a autenticidade da descoberta através de uma operação **AND** entre sobrescrever um `service_id` legítimo via `POST /register` (`C1`) e redirecionar a descoberta para um URL malicioso após a expiração da *cache* de 10 s do Ingestion (`C2`).
