#!/usr/bin/env bash
set -Eeuo pipefail

LOG_DIR="${LOG_DIR:-app/logs}"
LOG_FILE="$LOG_DIR/security.log"
MAX_SIZE="${MAX_SIZE:-10485760}"
MAX_HISTORY="${MAX_HISTORY:-5}"

SERVICES_STOPPED=0

restart_services() {
    echo "[ROTACION] Arrancando servicios..."
    docker compose up -d
    SERVICES_STOPPED=0
}

cleanup() {
    status=$?
    if [ "$SERVICES_STOPPED" -eq 1 ]; then
        echo "[ERROR] Recuperando los servicios..."
        docker compose up -d || true
    fi
    exit "$status"
}

trap cleanup EXIT

if [ ! -f "$LOG_FILE" ]; then
    echo "[ERROR] No existe $LOG_FILE"
    exit 1
fi

if ! [[ "$MAX_SIZE" =~ ^[0-9]+$ ]] ||
   ! [[ "$MAX_HISTORY" =~ ^[0-9]+$ ]] ||
   [ "$MAX_SIZE" -lt 1 ] ||
   [ "$MAX_HISTORY" -lt 1 ]; then
    echo "[ERROR] Parámetros de rotación no válidos."
    exit 1
fi

CURRENT_SIZE=$(wc -c < "$LOG_FILE")
echo "[ROTACION] Tamaño actual: $CURRENT_SIZE bytes"

if [ "$CURRENT_SIZE" -lt "$MAX_SIZE" ]; then
    echo "[ROTACION] El registro todavía no alcanza el umbral."
    exit 0
fi

TIMESTAMP=$(date -u +"%Y%m%dT%H%M%SZ")
ARCHIVE="$LOG_DIR/security-$TIMESTAMP.log"

if [ -e "$ARCHIVE" ]; then
    echo "[ERROR] Ya existe el archivo histórico $ARCHIVE"
    exit 1
fi

echo "[ROTACION] Deteniendo servicios..."
SERVICES_STOPPED=1
docker compose stop siem api victima

echo "[ROTACION] Archivando registro..."
mv "$LOG_FILE" "$ARCHIVE"
: > "$LOG_FILE"

echo "[ROTACION] Conservando los últimos $MAX_HISTORY históricos..."

find "$LOG_DIR" -maxdepth 1 -type f \
    -name 'security-????????T??????Z.log' \
    -printf '%f\n' |
    sort -r |
    tail -n +"$((MAX_HISTORY + 1))" |
    while IFS= read -r old_file; do
        [ -n "$old_file" ] && rm -f -- "$LOG_DIR/$old_file"
    done

restart_services

echo "[ROTACION] Completada."
echo "[ROTACION] Archivo histórico: $ARCHIVE"
echo "[ROTACION] Registro nuevo: $LOG_FILE"

trap - EXIT
