
from flask import Flask, request, jsonify
from datetime import datetime, timedelta, timezone
import threading
import time
import random

# metrics
from prometheus_client import generate_latest, CONTENT_TYPE_LATEST
from monitoring.middleware import instrument_app

from monitoring.metrics import (
    increment_registry_registration,
    increment_registry_overwrite,
    update_registry_entries_per_name,
)

import os, json
from common.auth import Verifier, load_keyring

app = Flask(__name__)

instrument_app(app)

# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

HEALTH_TIMEOUT = 15  # seconds
CLEANUP_INTERVAL = 5  # seconds

registry = {}
registry_lock = threading.Lock()
update_registry_entries_per_name({})

# --------------------------------------------------
# AUTHENTICATION
# --------------------------------------------------

AUTH_ON = os.environ.get("AUTH_MODE", "off") == "on"
if AUTH_ON:
    _ring = load_keyring(os.environ["KEYS_PATH"])
    verifier = Verifier(_ring["recv"])
    with open(os.environ["POLICY_PATH"]) as f:
        policy = json.load(f)

def authenticate():
    """Devolve (emissor, None) ou (None, resposta de erro)."""
    if not AUTH_ON:
        return None, None
    path = request.path + (("?" + request.query_string.decode()) if request.query_string else "")
    ok, info = verifier.verify(request.method, path, request.get_data(), request.headers)
    if not ok:
        print(f"AUTH_FAIL reason={info} src_ip={request.remote_addr} path={request.path}", flush=True)
        return None, (jsonify({"error": "unauthorized"}), 401)
    return info, None

# --------------------------------------------------
# REGISTRATION
# --------------------------------------------------

@app.route('/register', methods=['POST'])
def register():
    who, err = authenticate()
    if err:
        return err
    data = request.get_json(silent=True)

    if not data:
        return jsonify({
            "error": "Missing JSON body"
        }), 400

    service_id = data.get("service_id")
    name = data.get("name")
    url = data.get("url")

    if not service_id or not name or not url:
        return jsonify({
            "error": "Missing service_id, name or url"
        }), 400

    if AUTH_ON:
        pol = policy.get(who)
        # service_id = <tipo>-<pais>-<regiao>-<dc>-<rack>-<no>
        parts = service_id.split("-")
        loc = [data.get(k) for k in ("country", "region", "dc", "rack", "node")]
        if (not pol or service_id != who
                or name != pol["name"] or url != pol["url"]
                or data.get("type") != pol["type"]
                or len(parts) != 6 or loc != parts[1:]):
            print(f"AUTH_DENY sender={who} service_id={service_id} name={name} "
                  f"url={url} src_ip={request.remote_addr}", flush=True)
            return jsonify({"error": "forbidden"}), 403

    service = {
        "name": name,
        "url": url,
        "type": data.get("type"),
        "country": data.get("country"),
        "region": data.get("region"),
        "dc": data.get("dc"),
        "rack": data.get("rack"),
        "node": data.get("node"),
        "last_seen": datetime.now(timezone.utc).replace(tzinfo=None)
    }

    with registry_lock:

        # Branch C: detect overwrite of existing service_id
        if service_id in registry:
            increment_registry_overwrite()
            old_url = registry[service_id]["url"]

            if old_url != url:
                print(f"REGISTRY_OVERWRITE service_id={service_id} src_ip={request.remote_addr} old_url={old_url} new_url={url}", flush=True)

        # Branch B: count registrations by service name
        increment_registry_registration(name)

        registry[service_id] = service

    return jsonify({
        "message": "Service registered",
        "service_id": service_id
    }), 200


# --------------------------------------------------
# LIST SERVICES + FILTERS
# --------------------------------------------------

@app.route('/services', methods=['GET'])
def get_all_services():
    # Remove expired registrations before listing
    remove_dead_services()

    filters = request.args.to_dict()

    with registry_lock:
        result = {}

        for service_id, service in registry.items():
            matches = all(
                service.get(key) == value
                for key, value in filters.items()
            )

            if not matches:
                continue

            result[service_id] = {
                **service,
                "last_seen": service["last_seen"].isoformat()
            }

    return jsonify(result), 200


# --------------------------------------------------
# HEARTBEAT
# --------------------------------------------------

@app.route('/heartbeat', methods=['POST'])
def heartbeat():
    data = request.get_json(silent=True)

    who, err = authenticate()
    if err:
        return err

    if not data:
        return jsonify({
            "error": "Missing JSON body"
        }), 400

    service_id = data.get("service_id")
    if AUTH_ON and service_id != who:
        return jsonify({"error": "forbidden"}), 403

    with registry_lock:
        if service_id not in registry:
            return jsonify({
                "error": "Unknown service"
            }), 404

        registry[service_id]["last_seen"] = datetime.now(timezone.utc).replace(tzinfo=None)

    return jsonify({
        "status": "alive"
    }), 200


# --------------------------------------------------
# SERVICE DISCOVERY
# --------------------------------------------------

@app.route('/services/<service_name>', methods=['GET'])
def discover(service_name):
    # Remove expired registrations first
    remove_dead_services()

    filters = request.args.to_dict()
    now = datetime.now(timezone.utc).replace(tzinfo=None)

    with registry_lock:
        available = []

        for service_id, service in registry.items():
            if service["name"] != service_name:
                continue

            # Apply optional metadata filters
            if not all(
                service.get(key) == value
                for key, value in filters.items()
            ):
                continue

            # Only return healthy instances
            if now - service["last_seen"] < timedelta(
                seconds=HEALTH_TIMEOUT
            ):
                available.append({
                    "service_id": service_id,
                    "url": service["url"]
                })

        if not available:
            return jsonify({
                "error": "No healthy instances"
            }), 404

        selected = random.choice(available)

    return jsonify({
        "service_id": selected["service_id"],
        "url": selected["url"]
    }), 200


# --------------------------------------------------
# HEALTH CHECK
# --------------------------------------------------

@app.route('/health', methods=['GET'])
def health():
    return jsonify({
        "status": "ok"
    }), 200

# --------------------------------------------------
# Metrics
# --------------------------------------------------

@app.route('/metrics', methods=['GET'])
def metrics():
    return generate_latest(), 200, {
        "Content-Type": CONTENT_TYPE_LATEST
    }


# --------------------------------------------------
# REMOVE DEAD SERVICES
# --------------------------------------------------

def remove_dead_services():
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    cutoff = now - timedelta(seconds=HEALTH_TIMEOUT)

    with registry_lock:
        dead = [
            service_id
            for service_id, service in registry.items()
            if service["last_seen"] <= cutoff
        ]

        for service_id in dead:
            del registry[service_id]

        # Branch C: count remaining Registry entries by service name
        entries_per_name = {}

        for service in registry.values():
            name = service["name"]

            entries_per_name[name] = (
                entries_per_name.get(name, 0) + 1
            )

        update_registry_entries_per_name(entries_per_name)

    if dead:
        print("Removed inactive services:", dead)


def cleanup_loop():
    while True:
        try:
            remove_dead_services()
        except Exception as e:
            print("Cleanup error:", e)

        time.sleep(CLEANUP_INTERVAL)


# --------------------------------------------------
# START
# --------------------------------------------------

if __name__ == '__main__':
    cleanup_thread = threading.Thread(
        target=cleanup_loop,
        daemon=True
    )
    cleanup_thread.start()

    app.run(
        host="0.0.0.0",
        port=5050,
        threaded=True
    )
