import os, random, uuid
import pytest, requests

from common.auth import signed_request, load_keyring

REGISTRY = os.environ.get("REGISTRY", "http://localhost:5050")
INGESTION = os.environ.get("INGESTION", "http://localhost:5001")
STORAGE = os.environ.get("STORAGE", "http://localhost:5002")
ANALYTICS = os.environ.get("ANALYTICS", "http://localhost:5003")

AUTH_ON = os.environ.get("AUTH_MODE") == "on"
SEC = "security/out/local/keys"
ING = "ingestion-pt-aveiro-dc1-r01-n02"
SENSOR = "sensor-pt-aveiro-dc1-r02-n03"

pytestmark = pytest.mark.integration


def post_ingest(payload, timeout=5):
    """POST /ingest; assinado como SENSOR se AUTH_MODE=on."""
    url = f"{INGESTION}/ingest"
    if not AUTH_ON:
        return requests.post(url, json=payload, timeout=timeout)
    key = load_keyring(f"{SEC}/{SENSOR}.json")["send"][ING]
    return signed_request("POST", url, SENSOR, key, payload, timeout)


def new_reading():
    """Leitura própria do teste. Com auth ligada, o device_id tem de ser o do emissor.
    Temperatura em 40-60 para não colidir com as leituras reais dos sensores (20-30)."""
    device_id = SENSOR if AUTH_ON else f"it-{uuid.uuid4().hex[:12]}"
    return {"device_id": device_id, "temperature": round(random.uniform(40, 60), 3)}


@pytest.fixture(scope="session", autouse=True)
def system_up():
    try:
        requests.get(f"{REGISTRY}/health", timeout=2).raise_for_status()
    except requests.RequestException:
        pytest.skip("sistema não está a correr (./run_local.sh)")


@pytest.fixture
def ingested_reading():
    """Cada teste que a pede obtém uma leitura própria, já ingerida."""
    reading = new_reading()
    r = post_ingest(reading)
    assert r.status_code == 200, f"setup falhou: {r.status_code} {r.text}"
    return reading


def test_registry_lists_required_services():
    services = requests.get(f"{REGISTRY}/services", timeout=5).json()
    names = {s["name"] for s in services.values()}
    assert {"storage-service", "ingestion-service", "analytics-service"} <= names


def test_discovery_returns_storage():
    r = requests.get(f"{REGISTRY}/services/storage-service", timeout=5)
    assert r.status_code == 200
    assert r.json()["url"].rstrip("/") == STORAGE.rstrip("/")


def test_ingestion_accepts_valid_reading():
    r = post_ingest(new_reading())
    assert r.status_code == 200
    assert r.json()["status"] == "ingested"


def test_storage_persists_reading(ingested_reading):
    rows = requests.get(f"{STORAGE}/temperatures?limit=500", timeout=5).json()
    match = [
        x for x in rows
        if x["device_id"] == ingested_reading["device_id"]
        and x["temperature"] == pytest.approx(ingested_reading["temperature"], abs=1e-6)
    ]
    assert match, "leitura ingerida não apareceu no Storage"


def test_analytics_average_is_numeric():
    r = requests.get(f"{ANALYTICS}/average", timeout=5)
    assert r.status_code == 200
    assert isinstance(r.json()["average_temperature"], (int, float))


@pytest.mark.parametrize("payload", [
    {"temperature": 25.5},
    {"device_id": "x"},
    {"device_id": "x", "temperature": "hot"},
    {"device_id": "x", "temperature": 999.9},
    {"device_id": "x", "temperature": -999.9},
    {"device_id": "x" * 200, "temperature": 25.5},
])
def test_ingestion_rejects_invalid_input(payload):
    # assinado (com auth ligada) para chegar à validação: o 400 vem antes do 403
    r = post_ingest(payload)
    assert r.status_code == 400
