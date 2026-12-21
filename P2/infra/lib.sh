#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE=ssle-base
COUNTRY=pt; REGION=aveiro; DC=dc1

cname() { echo "$1-$COUNTRY-$REGION-$DC-$2-$3"; }

REGISTRY=$(cname registry r01 n01)
INGESTION=$(cname ingestion r01 n02)
STORAGE=$(cname storage r02 n01)
ANALYTICS=$(cname analytics r02 n02)
REGISTRY_URL="http://$REGISTRY.incus:5050"

AUTH_MODE=${AUTH_MODE:-off}
SEC_ENV=${SEC_ENV:-incus}
SEC="$ROOT/security/out/$SEC_ENV"
RELEASE_KEY=${RELEASE_KEY:-"$HOME/.ssle-release/release_key"}

INSTANCE_MANIFESTS_DIR="$SEC/instance-manifests"
mkdir -p "$INSTANCE_MANIFESTS_DIR"
chmod 700 "$SEC" "$INSTANCE_MANIFESTS_DIR" 2>/dev/null || true

# deploy <tipo> <rack> <nó> <porta> <comando> <ficheiro>...
deploy() {
    local type=$1 rack=$2 node=$3 port=$4 exec_cmd=$5; shift 5
    local name; name=$(cname "$type" "$rack" "$node")

    if incus info "$name" >/dev/null 2>&1; then incus delete -f "$name"; fi
    incus launch "$IMAGE" "$name" >/dev/null
    incus exec "$name" -- systemctl is-system-running --wait >/dev/null 2>&1 || true

    # -------- /etc/ssle/env --------
    local env_file="/tmp/ssle_env_$name"
    {
        echo "SERVICE_NAME=${type}-service"
        echo "SERVICE_ID=$name"
        echo "DEVICE_ID=$name"
        echo "SERVICE_TYPE=$type"
        echo "SERVICE_URL=http://$name.incus:$port"
        echo "REGISTRY_URL=$REGISTRY_URL"
        echo "COUNTRY=$COUNTRY"
        echo "REGION=$REGION"
        echo "DC=$DC"
        echo "RACK=$rack"
        echo "NODE=$node"
        echo "DB_PATH=/var/lib/ssle/temp_data.db"
        echo "PYTHONUNBUFFERED=1"
        echo "AUTH_MODE=$AUTH_MODE"
        if [ "$AUTH_MODE" = "on" ]; then
            echo "KEYS_PATH=/etc/ssle/keys.json"
            [ "$type" = "registry" ] && echo "POLICY_PATH=/etc/ssle/policy.json"
        fi
        [ -n "${EXTRA_ENV:-}" ] && echo "$EXTRA_ENV"
    } > "$env_file"

    incus file push "$env_file" "$name/etc/ssle/env"

    # -------- chaves (só com AUTH_MODE=on) --------
    if [ "$AUTH_MODE" = "on" ]; then
        if [ ! -f "$SEC/keys/$name.json" ]; then
            echo "ERRO: falta $SEC/keys/$name.json. Corre antes:" >&2
            echo "  python3 security/gen_keys.py --env $SEC_ENV" >&2
            exit 1
        fi
        incus file push "$SEC/keys/$name.json" "$name/etc/ssle/keys.json"
        incus exec "$name" -- chmod 600 /etc/ssle/keys.json
        incus exec "$name" -- chown ssle:ssle /etc/ssle/keys.json

        if [ "$type" = "registry" ]; then
            incus file push "$SEC/policy.json" "$name/etc/ssle/policy.json"
            incus exec "$name" -- chown ssle:ssle /etc/ssle/policy.json
        fi
    fi

    incus exec "$name" -- mkdir -p /var/log/ssle
    incus exec "$name" -- chown -R ssle:ssle /var/log/ssle

    # -------- código partilhado: monitoring/ E common/ --------
    # (common/auth.py é importado incondicionalmente por todos os serviços,
    # por isso falta mesmo com AUTH_MODE=off)
    incus exec "$name" -- mkdir -p /opt/ssle/monitoring /opt/ssle/common
    incus file push "$ROOT/monitoring/metrics.py" "$name/opt/ssle/monitoring/"
    incus file push "$ROOT/monitoring/middleware.py" "$name/opt/ssle/monitoring/"
    incus file push "$ROOT/common/auth.py" "$name/opt/ssle/common/"
    if [ -f "$ROOT/common/__init__.py" ]; then
        incus file push "$ROOT/common/__init__.py" "$name/opt/ssle/common/"
    else
        : > /tmp/ssle_empty_init
        incus file push /tmp/ssle_empty_init "$name/opt/ssle/common/__init__.py"
        rm -f /tmp/ssle_empty_init
    fi
    if [ -f "$ROOT/monitoring/__init__.py" ]; then
        incus file push "$ROOT/monitoring/__init__.py" "$name/opt/ssle/monitoring/"
    fi

    for f in "$@"; do
        incus file push "$ROOT/$f" "$name/opt/ssle/"
    done

    # -------- ssle.service renderizado --------
    local rendered_unit="/tmp/ssle_unit_$name"
    sed "s|@EXEC@|$exec_cmd|" "$ROOT/infra/ssle.service" > "$rendered_unit"
    incus file push "$rendered_unit" "$name/etc/systemd/system/ssle.service"
    incus exec "$name" -- systemctl daemon-reload
    incus exec "$name" -- systemctl enable --now ssle >/dev/null

    # -------- manifest de instância (supply chain) --------
    _write_instance_manifest "$name" "$type" "$env_file" "$rendered_unit"

    rm -f "$env_file" "$rendered_unit"
    echo "OK  $name"
}

_write_instance_manifest() {
    local name=$1 type=$2 env_file=$3 rendered_unit=$4
    local copies_dir="$INSTANCE_MANIFESTS_DIR/$name"
    mkdir -p "$copies_dir"
    chmod 700 "$copies_dir"

    cp "$env_file" "$copies_dir/env"
    cp "$rendered_unit" "$copies_dir/ssle.service"

    # set -u seguro: array pode ficar vazio (AUTH_MODE=off)
    local extra_files=()
    if [ "$AUTH_MODE" = "on" ]; then
        cp "$SEC/keys/$name.json" "$copies_dir/keys.json"
        chmod 600 "$copies_dir/keys.json"
        extra_files+=("keys.json:/etc/ssle/keys.json")
        if [ "$type" = "registry" ]; then
            cp "$SEC/policy.json" "$copies_dir/policy.json"
            chmod 600 "$copies_dir/policy.json"
            extra_files+=("policy.json:/etc/ssle/policy.json")
        fi
    fi

    python3 "$ROOT/security/write_instance_manifest.py" \
        --service-id "$name" \
        --copies-dir "$copies_dir" \
        --target-env "/etc/ssle/env" \
        --target-unit "/etc/systemd/system/ssle.service" \
        --extra "${extra_files[@]+"${extra_files[@]}"}"

    if [ -f "$RELEASE_KEY" ]; then
        rm -f "$copies_dir/manifest.json.sig"   # evita o prompt de overwrite
        ssh-keygen -Y sign -f "$RELEASE_KEY" -n ssle-release \
            "$copies_dir/manifest.json" >/dev/null
    else
        echo "[AVISO] $name: RELEASE_KEY não encontrada; manifest NÃO assinado." >&2
        echo "        o integrity_check.py vai recusar este manifest (fail-closed)." >&2
    fi
}
