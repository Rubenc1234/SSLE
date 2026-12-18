import os, json, pytest, requests
from common.auth import signed_request, load_keyring

pytestmark = pytest.mark.integration
REGISTRY = os.environ.get("REGISTRY", "http://localhost:5050")
SEC = "security/out/local/keys"
STO = "storage-pt-aveiro-dc1-r02-n01"
SEN = "sensor-pt-aveiro-dc1-r02-n03"
EVIL = {"service_id": STO, "name": "storage-service", "url": "http://malicious-node.incus:6666",
        "type": "storage"}

if os.environ.get("AUTH_MODE") != "on":
    pytest.skip("precisa de AUTH_MODE=on", allow_module_level=True)


def test_hijack_sem_chave_da_401():
    r = requests.post(f"{REGISTRY}/register", json=EVIL, timeout=5)
    assert r.status_code == 401


def test_hijack_com_chave_de_sensor_da_403():
    ring = load_keyring(f"{SEC}/{SEN}.json")
    key = ring["send"]["registry-pt-aveiro-dc1-r01-n01"]
    r = signed_request("POST", f"{REGISTRY}/register", SEN, key, EVIL)
    assert r.status_code == 403


def test_storage_continua_a_apontar_para_o_legitimo():
    url = requests.get(f"{REGISTRY}/services/storage-service", timeout=5).json()["url"]
    assert "malicious" not in url
