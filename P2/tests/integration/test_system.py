import os, uuid
import pytest, requests

REGISTRY = os.environ.get("REGISTRY", "http://localhost:5050")
INGESTION = os.environ.get("INGESTION", "http://localhost:5001")
STORAGE = os.environ.get("STORAGE", "http://localhost:5002")
ANALYTICS = os.environ.get("ANALYTICS", "http://localhost:5003")

pytestmark = pytest.mark.integration


@pytest.fixture(scope="session", autouse=True)
def system_up():
    try:
        requests.get(f"{REGISTRY}/health", timeout=2).raise_for_status()
    except requests.RequestException:
        pytest.skip("sistema não está a correr (./run_local.sh)")


@pytest.fixture
def ingested_reading():
    """Cada teste que a pede obtém uma leitura própria, já ingerida."""
    reading = {"device_id": f"it-{uuid.uuid4().hex[:12]}", "temperature": 25.5}
    r = requests.post(f"{INGESTION}/ingest", json=reading, timeout=5)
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
    r = requests.post(f"{INGESTION}/ingest",
                      json={"device_id": f"it-{uuid.uuid4().hex[:12]}", "temperature": 25.5},
                      timeout=5)
    assert r.status_code == 200
    assert r.json()["status"] == "ingested"


def test_storage_persists_reading(ingested_reading):
    rows = requests.get(f"{STORAGE}/temperatures?limit=500", timeout=5).json()
    match = [x for x in rows if x["device_id"] == ingested_reading["device_id"]]
    assert match, "leitura ingerida não apareceu no Storage"
    assert match[0]["temperature"] == pytest.approx(ingested_reading["temperature"], abs=0.001)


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
    r = requests.post(f"{INGESTION}/ingest", json=payload, timeout=5)
    assert r.status_code == 400
