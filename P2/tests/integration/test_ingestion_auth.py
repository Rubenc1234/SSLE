import os, pytest, requests
from common.auth import signed_request, load_keyring

pytestmark = pytest.mark.integration
INGESTION = os.environ.get("INGESTION", "http://localhost:5001")
STORAGE = os.environ.get("STORAGE", "http://localhost:5002")
SEC = "security/out/local/keys"
ING = "ingestion-pt-aveiro-dc1-r01-n02"
SEN1 = "sensor-pt-aveiro-dc1-r02-n03"
SEN2 = "sensor-pt-aveiro-dc1-r03-n01"

if os.environ.get("AUTH_MODE") != "on":
    pytest.skip("precisa de AUTH_MODE=on", allow_module_level=True)


def _ingest(sender, device_id, temp=25.0):
    key = load_keyring(f"{SEC}/{sender}.json")["send"][ING]
    return signed_request("POST", f"{INGESTION}/ingest", sender, key,
                          {"device_id": device_id, "temperature": temp})


def test_ingest_sem_assinatura_da_401():
    r = requests.post(f"{INGESTION}/ingest",
                      json={"device_id": SEN1, "temperature": 25}, timeout=5)
    assert r.status_code == 401


def test_ingest_assinado_pelo_proprio_sensor_da_200():
    assert _ingest(SEN1, SEN1).status_code == 200


def test_sensor_nao_se_faz_passar_por_outro_da_403():
    assert _ingest(SEN1, SEN2).status_code == 403


def test_input_invalido_assinado_continua_a_dar_400():
    assert _ingest(SEN1, SEN1, temp=999).status_code == 400


def test_chave_de_sensor_no_storage_da_401():
    # o Storage só conhece a chave do Ingestion
    key = load_keyring(f"{SEC}/{SEN1}.json")["send"][ING]
    r = signed_request("POST", f"{STORAGE}/store", SEN1, key,
                       {"device_id": SEN1, "temperature": 25})
    assert r.status_code == 401


def test_store_sem_assinatura_da_401():
    r = requests.post(f"{STORAGE}/store",
                      json={"device_id": "x", "temperature": 25}, timeout=5)
    assert r.status_code == 401


def test_health_continua_aberto():
    assert requests.get(f"{INGESTION}/health", timeout=5).status_code == 200
    assert requests.get(f"{STORAGE}/health", timeout=5).status_code == 200
