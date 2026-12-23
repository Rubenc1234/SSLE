update.sh:

#!/usr/bin/env bash

# Uso: infra/update.sh [--verify-only] <versao>

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

set -euo pipefail

die() {

	echo "ERRO: $*" >&2

	exit 1

}

VERIFY_ONLY=0

if [[ "${1:-}" == "--verify-only" ]]; then

	VERIFY_ONLY=1

	shift

fi

VERSION=${1:?"uso: update.sh [--verify-only] <versao>"}

[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
	die "versão tem de ser X.Y.Z"

RELEASES="$ROOT/security/releases"

STATE="$SEC/installed_version"

PUBLIC_KEY="$ROOT/security/release_key.pub"

[[ -s "$PUBLIC_KEY" ]] || die "release_key.pub inexistente ou vazio"

[[ -d "$RELEASES/$VERSION" ]] || die "release $VERSION não existe"

mkdir -p "$SEC"

# Mesmo lock utilizado pelo integrity_check.py.

# O modo append evita truncar o ficheiro.

exec 9>>"$SEC/update.lock"

flock -w 60 9 || die "lock ocupado"

STAGE=$(mktemp -d)

SUCCESS=0

UPDATE_STARTED=0

PREVIOUS=""

PREVIOUS_STAGE=""

declare -a touched_names=()

declare -a touched_types=()

declare -A restart_baseline=()

cleanup() {

	local rc=$?

	if [[ "$SUCCESS" != 1 && "$UPDATE_STARTED" == 1 ]]; then

		echo "[rollback] atualização incompleta; a tentar repor a versão anterior" >&2

		if [[ -n "$PREVIOUS" && -d "$PREVIOUS_STAGE" ]]; then

			# Repor os contentores alterados, pela ordem inversa.

			for ((i = ${#touched_names[@]} - 1; i >= 0; i--)); do

				local name="${touched_names[$i]}"

				local type="${touched_types[$i]}"

				local map_file="$STAGE/layout-$type"

				echo "[rollback] $name -> $PREVIOUS" >&2

				if [[ ! -s "$map_file" ]]; then

					echo "[rollback] layout indisponível para $name" >&2

					continue

				fi

				local rollback_ok=1

				while IFS=$'\t' read -r src dst; do

					[[ -n "$src" && -n "$dst" ]] || continue

					if ! incus file push --mode=0644 --uid=0 --gid=0 \
						"$PREVIOUS_STAGE/$src" "$name$dst"; then

						echo "[rollback] falha ao repor $dst em $name" >&2

						rollback_ok=0

					fi

				done <"$map_file"

				if ! incus exec "$name" -- systemctl restart ssle; then

					echo "[rollback] falha ao reiniciar ssle em $name" >&2

					rollback_ok=0

				fi

				if ! incus exec "$name" -- systemctl is-active --quiet ssle; then

					echo "[rollback] ssle não ficou ativo em $name" >&2

					rollback_ok=0

				fi

				if [[ "$rollback_ok" == 1 ]]; then

					echo "[rollback] OK $name" >&2

				else

					echo "[rollback] INCOMPLETO $name; requer intervenção" >&2

				fi

			done

			# Restaurar os indicadores globais da versão instalada.

			ln -sfn "$PREVIOUS" "$RELEASES/current"

			printf '%s\n' "$PREVIOUS" >"$STATE"

			echo "[rollback] current e installed_version repostos para $PREVIOUS" >&2

		else

			echo "[rollback] não existe versão anterior preparada; intervenção manual necessária" >&2

		fi

	fi

	rm -rf "$STAGE"

	return "$rc"

}

trap cleanup EXIT

prepare_release() {

	local version="$1"

	local destination="$2"

	mkdir -p "$destination"

	cp -a "$RELEASES/$version/." "$destination/" ||
		die "não foi possível copiar a release $version"

	[[ -s "$destination/manifest.json" ]] ||
		die "manifest.json em falta na release $version"

	[[ -s "$destination/manifest.json.sig" ]] ||
		die "manifest.json.sig em falta na release $version"

	local allowed="$destination/allowed_signers"

	printf '* namespaces="ssle-release" %s\n' \
		"$(tr -d '\r\n' <"$PUBLIC_KEY")" >"$allowed"

	ssh-keygen -Y verify \
		-f "$allowed" \
		-I ssle-release \
		-n ssle-release \
		-s "$destination/manifest.json.sig" \
		<"$destination/manifest.json" >/dev/null ||
		die "assinatura inválida na release $version"

	python3 - "$destination" "$version" "$ROOT/security" <<'PY'

import hashlib

import json

import pathlib

import sys

stage = pathlib.Path(sys.argv[1])

version = sys.argv[2]

security_dir = sys.argv[3]

sys.path.insert(0, security_dir)

sys.dont_write_bytecode = True

from layout import SERVICE, layout

manifest_path = stage / "manifest.json"

manifest = json.loads(manifest_path.read_text())

if manifest.get("kind") != "code-manifest":

sys.exit("tipo de manifest inválido")

if manifest.get("version") != version:

sys.exit("versão do manifest não corresponde à versão pedida")

files = manifest.get("files")

if not isinstance(files, dict):

sys.exit("campo files inválido no manifest")

# Todos os ficheiros usados pelo layout têm de estar assinados.

needed = {src for service_type in SERVICE for src in layout(service_type)}

missing = needed - set(files)

if missing:

sys.exit(f"ficheiros em falta no manifest: {sorted(missing)}")

# Verificar os caminhos e os hashes de todos os ficheiros declarados.

for rel, expected in files.items():

path = pathlib.PurePosixPath(rel)

if path.is_absolute() or ".." in path.parts:

sys.exit(f"caminho inválido no manifest: {rel}")

source = stage.joinpath(*path.parts)

if not source.is_file():

sys.exit(f"ficheiro em falta na release: {rel}")

actual = hashlib.sha256(source.read_bytes()).hexdigest()

if actual != expected:

sys.exit(f"hash errado: {rel}")

PY

}

# Preparar e validar a release pedida.

prepare_release "$VERSION" "$STAGE/current"

# Anti-rollback: só aceitar uma versão estritamente superior.

if [[ -f "$STATE" ]]; then

	PREVIOUS=$(cat "$STATE")

	[[ "$PREVIOUS" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
		die "installed_version inválida: $PREVIOUS"

	highest=$(printf '%s\n%s\n' "$PREVIOUS" "$VERSION" | sort -V | tail -n1)

	[[ "$VERSION" != "$PREVIOUS" && "$highest" == "$VERSION" ]] ||
		die "rollback recusado (instalada: $PREVIOUS, pedida: $VERSION)"

	# Preparar também a versão anterior para permitir rollback.

	[[ -d "$RELEASES/$PREVIOUS" ]] ||
		die "release anterior $PREVIOUS não existe; não é seguro atualizar"

	PREVIOUS_STAGE="$STAGE/previous"

	prepare_release "$PREVIOUS" "$PREVIOUS_STAGE"

fi

echo "[ok] release $VERSION verificada"

if [[ "$VERIFY_ONLY" == 1 ]]; then

	exit 0

fi

# Obter a lista de contentores.

listing="$STAGE/containers.csv"

incus list --format csv -c ns >"$listing" ||
	die "não foi possível listar os contentores"

declare -a target_names=()

declare -a target_types=()

for type in registry storage ingestion analytics sensor; do

	found=0

	while IFS=, read -r name state; do

		[[ "$name" == "$type-$COUNTRY-$REGION-$DC-"* ]] || continue

		[[ "$state" == "RUNNING" ]] ||
			die "$name não está RUNNING"

		target_names+=("$name")

		target_types+=("$type")

		found=1

	done <"$listing"

	[[ "$found" == 1 ]] || die "nenhum contentor do tipo $type"

done

# Preparar os mapeamentos origem -> destino através da função layout().

for type in registry storage ingestion analytics sensor; do

	map_file="$STAGE/layout-$type"

	python3 - "$ROOT/security" "$type" >"$map_file" <<'PY'

import sys

sys.path.insert(0, sys.argv[1])

sys.dont_write_bytecode = True

from layout import layout

for src, dst in layout(sys.argv[2]).items():

print(f"{src}\t{dst}")

PY

	[[ -s "$map_file" ]] || die "layout vazio para $type"

done

# Capturar o número de reinícios antes da atualização.

get_nrestarts() {

	local name="$1"

	local value

	value=$(incus exec "$name" -- systemctl show ssle -p NRestarts --value) ||
		return 1

	[[ "$value" =~ ^[0-9]+$ ]] || return 1

	printf '%s' "$value"

}

for name in "${target_names[@]}"; do

	restart_baseline["$name"]=$(get_nrestarts "$name") ||
		die "não foi possível obter NRestarts de $name"

done

healthy() {

	local name="$1"

	local type="$2"

	local baseline="$3"

	local port=""

	case "$type" in

	registry) port=5050 ;;

	ingestion) port=5001 ;;

	storage) port=5002 ;;

	analytics) port=5003 ;;

	sensor) port="" ;;

	esac

	sleep 5

	incus exec "$name" -- systemctl is-active --quiet ssle ||
		return 1

	local current

	current=$(get_nrestarts "$name") || return 1

	[[ "$current" == "$baseline" ]] || return 1

	if [[ -n "$port" ]]; then

		incus exec "$name" -- \
			curl -fsS --max-time 3 \
			"http://127.0.0.1:$port/health" >/dev/null ||
			return 1

	fi

}

# Atualizar os contentores, um a um.

for i in "${!target_names[@]}"; do

	type="${target_types[$i]}"

	name="${target_names[$i]}"

	map_file="$STAGE/layout-$type"

	echo "[update] $name -> $VERSION"

	# Registar antes da primeira escrita: mesmo uma falha a meio

	# da cópia obriga a tentar repor este contentor.

	touched_names+=("$name")

	touched_types+=("$type")

	UPDATE_STARTED=1

	while IFS=$'\t' read -r src dst; do

		[[ -n "$src" && -n "$dst" ]] || continue

		incus file push \
			--mode=0644 \
			--uid=0 \
			--gid=0 \
			"$STAGE/current/$src" \
			"$name$dst" ||
			die "falha ao copiar $src para $name:$dst"

	done <"$map_file"

	incus exec "$name" -- systemctl restart ssle ||
		die "falha ao reiniciar ssle em $name"

	healthy "$name" "$type" "${restart_baseline[$name]}" ||
		die "$name não ficou saudável; atualização interrompida"

	echo "OK $name -> $VERSION"

done

# Só atualizar os indicadores globais depois de todos os contentores

# terem sido atualizados e validados.

UPDATE_STARTED=1

ln -sfn "$VERSION" "$RELEASES/current"

printf '%s\n' "$VERSION" >"$STATE.tmp"

mv -f "$STATE.tmp" "$STATE"

SUCCESS=1

echo "[ok] atualização concluída: $VERSION"
