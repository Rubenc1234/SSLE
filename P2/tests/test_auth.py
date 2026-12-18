import pytest
from common.auth import Verifier, derive_key, make_headers

MASTER = b"master-de-teste"
ING = "ingestion-pt-aveiro-dc1-r01-n02"
STO = "storage-pt-aveiro-dc1-r02-n01"
BODY = b'{"device_id":"s1","temperature":25.5}'


@pytest.fixture
def clock():
    return {"t": 1_000_000.0}


@pytest.fixture
def verifier(clock):
    # o Storage só conhece a chave de quem lhe envia (Ingestion)
    keys = {ING: derive_key(MASTER, ING, STO)}
    return Verifier(keys, now=lambda: clock["t"])


def hdrs(clock, key=None, body=BODY, path="/store", **kw):
    key = key or derive_key(MASTER, ING, STO)
    return make_headers(ING, key, "POST", path, body, ts=int(clock["t"]), **kw)


def test_valido(verifier, clock):
    assert verifier.verify("POST", "/store", BODY, hdrs(clock)) == (True, ING)


def test_corpo_alterado(verifier, clock):
    h = hdrs(clock)
    ok, why = verifier.verify("POST", "/store", b'{"device_id":"s1","temperature":99}', h)
    assert (ok, why) == (False, "bad_signature")


def test_caminho_alterado(verifier, clock):
    ok, why = verifier.verify("POST", "/outro", BODY, hdrs(clock))
    assert (ok, why) == (False, "bad_signature")


def test_chave_errada(verifier, clock):
    ok, why = verifier.verify("POST", "/store", BODY, hdrs(clock, key=b"x" * 32))
    assert (ok, why) == (False, "bad_signature")


def test_identidade_desconhecida(verifier, clock):
    h = hdrs(clock)
    h["X-Service-Id"] = "atacante"
    assert verifier.verify("POST", "/store", BODY, h) == (False, "unknown_identity")


def test_sem_cabecalhos(verifier):
    assert verifier.verify("POST", "/store", BODY, {}) == (False, "missing_headers")


def test_timestamp_antigo(verifier, clock):
    h = hdrs(clock)
    clock["t"] += 31
    assert verifier.verify("POST", "/store", BODY, h) == (False, "stale_timestamp")


def test_replay(verifier, clock):
    h = hdrs(clock)
    assert verifier.verify("POST", "/store", BODY, h)[0] is True
    assert verifier.verify("POST", "/store", BODY, h) == (False, "replay")


def test_nonces_diferentes_passam(verifier, clock):
    assert verifier.verify("POST", "/store", BODY, hdrs(clock))[0] is True
    assert verifier.verify("POST", "/store", BODY, hdrs(clock))[0] is True


def test_nonce_expira_da_cache(verifier, clock):
    h = hdrs(clock)
    verifier.verify("POST", "/store", BODY, h)
    clock["t"] += 100
    assert len(verifier._seen) == 1
    verifier.verify("POST", "/store", BODY, hdrs(clock))  # dispara a limpeza
    assert len(verifier._seen) == 1  # o antigo saiu, entrou o novo


def test_chaves_por_ligacao_sao_distintas():
    assert derive_key(MASTER, ING, STO) != derive_key(MASTER, STO, ING)
    assert derive_key(MASTER, ING, STO) != derive_key(MASTER, "outro", STO)
