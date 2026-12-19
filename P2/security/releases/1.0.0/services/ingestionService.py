
from flask import Flask, request, jsonify
import os
import requests
import threading
import time

from monitoring.middleware import instrument_app
from prometheus_client import generate_latest

from common.auth import signed_post, REGISTRY_ID, build_verifier, authenticate_flask

app = Flask(__name__)

instrument_app(app)
verifier = build_verifier()   # None se AUTH_MODE=off

# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

REGISTRY_URL = os.environ.get(
    "REGISTRY_URL",
    "http://localhost:5050"
).rstrip("/")

SERVICE_NAME = os.environ.get(
    "SERVICE_NAME",
    "ingestion-service"
)

SERVICE_ID = os.environ.get(
    "SERVICE_ID",
    "ingestion-001"
)

SERVICE_URL = os.environ.get(
    "SERVICE_URL",
    "http://localhost:5001"
)

SERVICE_TYPE = os.environ.get(
    "SERVICE_TYPE",
    "ingestion"
)

COUNTRY = os.environ.get("COUNTRY", "pt")
REGION = os.environ.get("REGION", "aveiro")
DC = os.environ.get("DC", "dc1")
RACK = os.environ.get("RACK", "r01")
NODE = os.environ.get("NODE", "node1")

REQUEST_TIMEOUT = 5
DISCOVERY_TIMEOUT = 3
HEARTBEAT_INTERVAL = 5
DISCOVERY_CACHE_TTL = 10

# Storage discovery cache: (service_id, url)
_storage = None
_storage_time = 0.0
_storage_cache_lock = threading.Lock()

# Prevent concurrent registration attempts
registration_lock = threading.Lock()


# --------------------------------------------------
# REGISTRATION
# --------------------------------------------------

def register():
    payload = {
        "service_id": SERVICE_ID,
        "name": SERVICE_NAME,
        "url": SERVICE_URL,
        "type": SERVICE_TYPE,
        "country": COUNTRY,
        "region": REGION,
        "dc": DC,
        "rack": RACK,
        "node": NODE
    }

    try:
        """response = requests.post(
            f"{REGISTRY_URL}/register",
            json=payload,
            timeout=DISCOVERY_TIMEOUT
        )"""
        response = signed_post(f"{REGISTRY_URL}/register", payload, REGISTRY_ID, timeout=DISCOVERY_TIMEOUT)

        response.raise_for_status()

        print("Registry registration successful:", response.json())
        return True

    except requests.RequestException as e:
        print("Registration error:", e)
        return False


# --------------------------------------------------
# HEARTBEAT AND REGISTRATION RETRY
# --------------------------------------------------

def heartbeat():
    registered = False

    while True:
        try:
            if not registered:
                with registration_lock:
                    registered = register()

                if not registered:
                    time.sleep(HEARTBEAT_INTERVAL)
                    continue

            """response = requests.post(
                f"{REGISTRY_URL}/heartbeat",
                json={"service_id": SERVICE_ID},
                timeout=DISCOVERY_TIMEOUT
            )"""
            response = signed_post(f"{REGISTRY_URL}/heartbeat",
                        {"service_id": SERVICE_ID}, REGISTRY_ID,
                        timeout=REQUEST_TIMEOUT)

            if response.status_code == 404:
                print("Registry lost this service. Re-registering...")

                with registration_lock:
                    registered = register()

            elif response.ok:
                registered = True

            else:
                print(
                    "Heartbeat failed:",
                    response.status_code,
                    response.text
                )

        except requests.RequestException as e:
            print("Heartbeat error:", e)

        time.sleep(HEARTBEAT_INTERVAL)


# --------------------------------------------------
# STORAGE DISCOVERY
# --------------------------------------------------

def invalidate_storage_cache():
    global _storage, _storage_time
    with _storage_cache_lock:
        _storage = None
        _storage_time = 0.0


def discover_storage():
    """Devolve (service_id, url) do Storage."""
    global _storage, _storage_time

    now = time.monotonic()

    with _storage_cache_lock:
        if _storage and now - _storage_time < DISCOVERY_CACHE_TTL:
            return _storage
        cached = _storage

    try:
        response = requests.get(
            f"{REGISTRY_URL}/services/storage-service",
            timeout=DISCOVERY_TIMEOUT
        )
        response.raise_for_status()
        body = response.json()
        storage_url = body.get("url")
        storage_id = body.get("service_id")

        if not storage_url or not storage_id:
            raise ValueError("Registry returned no Storage URL/ID")

        # o GET ao Registry não é autenticado: só assinamos para identidades de Storage
        if not storage_id.startswith("storage-"):
            raise ValueError(f"service_id inesperado: {storage_id}")

        found = (storage_id, storage_url.rstrip("/"))

        with _storage_cache_lock:
            _storage = found
            _storage_time = time.monotonic()

        return found

    except (requests.RequestException, ValueError, TypeError) as e:
        print("Storage discovery error:", e)

        if cached:
            print("Using last known Storage:", cached[1])
            return cached

        raise RuntimeError(
            "Storage service unavailable and no cached URL exists"
        ) from e


# --------------------------------------------------
# INGEST
# --------------------------------------------------

@app.route('/ingest', methods=['POST'])
def ingest():
    sender, err = authenticate_flask(verifier)
    if err:
        return err

    data = request.get_json(silent=True)

    if not data:
        return jsonify({"error": "Missing JSON body"}), 400
    if not isinstance(data, dict):
        return jsonify({"error": "JSON body must be an object"}), 400

    device_id = data.get("device_id")
    temperature = data.get("temperature")

    if device_id is None or temperature is None:
        return jsonify({"error": "Missing device_id or temperature"}), 400

    device_id = str(device_id).strip()
    if not device_id or len(device_id) > 128:
        return jsonify({"error": "Invalid device_id"}), 400

    try:
        temperature = float(temperature)
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid temperature"}), 400

    if not (-50 <= temperature <= 100):
        return jsonify({"error": "Temperature must be between -50 and 100"}), 400

    # Um sensor só pode reportar em nome de si próprio.
    # (Depois da validação, para que input inválido continue a dar 400.)
    if verifier is not None and device_id != sender:
        print(f"AUTH_DENY sender={sender} device_id={device_id} "
              f"src_ip={request.remote_addr}", flush=True)
        return jsonify({"error": "forbidden"}), 403

    payload = {
        "device_id": device_id,
        "temperature": temperature,
        "source_ip": request.remote_addr
    }

    try:
        storage_id, storage_url = discover_storage()

        response = signed_post(
            f"{storage_url}/store",
            payload,
            storage_id,
            timeout=REQUEST_TIMEOUT
        )

        if response.status_code in (401, 403):
            # problema de chaves/política: tem de ficar visível nos logs
            print(f"STORAGE_AUTH_REJECTED status={response.status_code} "
                  f"storage={storage_id}", flush=True)
            invalidate_storage_cache()
            return jsonify({"error": "Storage rejected request"}), 502

        if response.status_code >= 500:
            invalidate_storage_cache()
            return jsonify({
                "error": "Storage server error",
                "storage_status": response.status_code
            }), 502

        if response.status_code != 200:
            return jsonify({
                "error": "Storage failed",
                "storage_status": response.status_code
            }), 502

    except (requests.RequestException, RuntimeError) as e:
        print("Storage forward error:", e, flush=True)
        invalidate_storage_cache()
        # mensagem genérica: não expor IDs/chaves internas ao cliente
        return jsonify({"error": "Storage unavailable"}), 503

    return jsonify({"status": "ingested"}), 200


# --------------------------------------------------
# HEALTH CHECK
# --------------------------------------------------

@app.route('/health', methods=['GET'])
def health():
    return jsonify({
        "status": "ok"
    }), 200

# --------------------------------------------------
# METRICS
# --------------------------------------------------

@app.route('/metrics', methods=['GET'])
def metrics():
    return generate_latest(), 200, {
        "Content-Type": "text/plain; version=0.0.4; charset=utf-8"
    }


# --------------------------------------------------
# START
# --------------------------------------------------

if __name__ == '__main__':
    heartbeat_thread = threading.Thread(
        target=heartbeat,
        daemon=True
    )
    heartbeat_thread.start()

    app.run(
        host="0.0.0.0",
        port=5001,
        threaded=True
    )
