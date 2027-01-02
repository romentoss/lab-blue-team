
import os
import json
import time
import socket
import joblib
import numpy as np
import uuid
import pandas as pd

from datetime import datetime, timezone
from pathlib import Path
from collections import defaultdict
from sklearn.ensemble import IsolationForest

# =====================================================
# CONFIGURACIÓN
# =====================================================

LOG_FILE = "/logs/security.log"
HEARTBEAT_FILE = Path("/tmp/siem-heartbeat")
HEARTBEAT_INTERVAL = 10
SOAR_WEBHOOK_URL = "http://victima:3000/admin/block-ip"
SOAR_TOKEN = os.environ["SOAR_TOKEN"]

UMBRAL_FALLOS = 3
# Modo de simulación del SOAR basado en reglas tradicionales
SOAR_REGLAS_MODO_SIMULACION = True

VENTANA_SEGUNDOS = 60
TIEMPO_APRENDIZAJE = 1800
MINIMO_MUESTRAS = 30

IA_MINIMO_EVENTOS = 5
IA_MINIMO_FALLOS = 2
IA_MINIMO_ERRORES_4XX = 2
IA_MODO_SIMULACION = True
ENTRENAMIENTO_EXCLUIR_FALLOS = True
ENTRENAMIENTO_EXCLUIR_4XX = True
ENTRENAMIENTO_EXCLUIR_5XX = True
# IPs de infraestructura excluidas de la deteccion IA
# Servicios de infraestructura identificados mediante DNS de Docker
SERVICIOS_INFRAESTRUCTURA = {
    "victima",
    "api",
    "siem"
}

def resolver_ips_infraestructura():
    ips = set()

    for servicio in SERVICIOS_INFRAESTRUCTURA:
        try:
            ip = socket.gethostbyname(servicio)
            ips.add(ip)
        except socket.gaierror:
            print(
                f"[CONFIG] No se pudo resolver el servicio: {servicio}"
            )

    return ips


# Caché de IPs de infraestructura, inicializada al arrancar el SIEM.
IPS_INFRAESTRUCTURA = set()

# IPs protegidas: nunca bloquear automáticamente
IPS_ALLOWLIST = {
    "172.18.0.1",  # Gateway Docker
}


MODEL_DIR = Path("/usr/src/siem/models")
MODEL_FILE = MODEL_DIR / "isolation_forest.joblib"
TRAINING_DATA_FILE = MODEL_DIR / "muestras_entrenamiento.csv"

# =====================================================
# ESTADO
# =====================================================

# Contadores de seguridad
intentos_fallidos = defaultdict(int)
ips_bloqueadas = set()

fallos_por_ip = defaultdict(list)
VENTANA_IP_SEGUNDOS = 60

# Correlación de fallos por usuario
fallos_por_usuario = defaultdict(list)
eventos_fallidos_por_usuario = defaultdict(list)

UMBRAL_FALLOS_USUARIO = 3
VENTANA_USUARIO_SEGUNDOS = 60
COOLDOWN_ALERTA_USUARIO = 60

ultima_alerta_usuario = {}

eventos_por_ip = defaultdict(list)
muestras_entrenamiento = []

modelo = None
modo_aprendizaje = True
inicio = time.time()
ultima_ventana = time.time()
ultimo_aviso_entrenamiento = 0

# =====================================================
# SOAR
# =====================================================
def ip_en_allowlist(ip):
    return (
        ip in IPS_ALLOWLIST
        or ip in IPS_INFRAESTRUCTURA
    )

def registrar_alerta_usuario(
    usuario, ip, total_fallos, eventos_fallidos=None
):
    eventos_fallidos = eventos_fallidos or []

    endpoints = list(dict.fromkeys(
        e.get("endpoint")
        for e in eventos_fallidos
        if e.get("endpoint")
    ))

    metodos = list(dict.fromkeys(
        e.get("method")
        for e in eventos_fallidos
        if e.get("method")
    ))

    codigos = [
        obtener_codigo_http(e)
        for e in eventos_fallidos
    ]

    alerta = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_id": str(uuid.uuid4()),
        "event": "user_bruteforce_alert",
        "source_ip": ip,
        "username": usuario,
        "event_severity": "high",
        "status": "DETECTED",
        "detection_method": "User correlation",
        "failed_attempts": total_fallos,
        "total_events": total_fallos,
        "endpoint": ", ".join(endpoints) or "N/A",
        "method": ", ".join(metodos) or "N/A",
        "http_4xx": sum(400 <= c < 500 for c in codigos),
        "http_5xx": sum(500 <= c < 600 for c in codigos),
        "window_seconds": VENTANA_USUARIO_SEGUNDOS
    }

    try:
        with open(LOG_FILE, "a", encoding="utf-8") as archivo:
            archivo.write(json.dumps(alerta) + "\n")

        print(
            f"[SIEM] Alerta de fuerza bruta registrada "
            f"para usuario {usuario}"
        )

    except Exception as error:
        print(f"[ERROR] No se pudo registrar la alerta: {error}")

def bloquear_ip_atacante(ip):
    import urllib.request

    try:
        datos = json.dumps({"ip": ip}).encode("utf-8")

        req = urllib.request.Request(
            SOAR_WEBHOOK_URL,
            data=datos,
            headers={
                "Content-Type": "application/json",
                "x-soar-token": SOAR_TOKEN
            },
            method="POST"
        )

        with urllib.request.urlopen(req, timeout=2) as resp:
            if resp.status == 200:
                print(f"[SOAR] IP bloqueada: {ip}")
                return True

    except Exception as e:
        print(f"[ERROR SOAR] {e}")

    return False



def obtener_codigo_http(evento):
    try:
        return int(evento.get("status_code") or 0)
    except (TypeError, ValueError):
        return 0
# =====================================================
# EXTRACCIÓN DE CARACTERÍSTICAS
# =====================================================

def extraer_caracteristicas(eventos):

    total = len(eventos)

    fallos = sum(
        1 for e in eventos
        if e.get("status") == "FAILED"
    )

    errores_4xx = sum(
        1 for e in eventos
        if 400 <= obtener_codigo_http(e) < 500
    )

    errores_5xx = sum(
        1 for e in eventos
        if obtener_codigo_http(e) >= 500
    )

    endpoints = len(set(
        e.get("endpoint", "")
        for e in eventos
        if e.get("endpoint")
    ))

    usuarios = len(set(
        e.get("username", "")
        for e in eventos
        if e.get("username") not in ("", "N/A", "unknown")
    ))

    tiempos = [
        e.get("response_time_ms", 0)
        for e in eventos
        if isinstance(e.get("response_time_ms"), (int, float))
    ]

    tiempo_medio = (
        float(np.mean(tiempos)) if tiempos else 0.0
    )

    metodos = len(set(
        e.get("method", "")
        for e in eventos
        if e.get("method")
    ))

    return [
        total,
        fallos,
        errores_4xx,
        errores_5xx,
        endpoints,
        usuarios,
        tiempo_medio,
        metodos
    ]


# =====================================================
# ENTRENAMIENTO
# =====================================================

def entrenar_modelo():

    global modelo, modo_aprendizaje

    if len(muestras_entrenamiento) < MINIMO_MUESTRAS:
        return False

    X = np.array(muestras_entrenamiento, dtype=float)

    modelo = IsolationForest(
        n_estimators=100,
        contamination=0.05,
        random_state=42
    )

    modelo.fit(X)

    MODEL_DIR.mkdir(parents=True, exist_ok=True)

# Guardar las muestras originales del entrenamiento


    columnas = [
        "total",
        "fallos",
        "errores_4xx",
        "errores_5xx",
        "endpoints",
        "usuarios",
        "tiempo_medio",
        "metodos"
    ]

    df = pd.DataFrame(X, columns=columnas)
    df.to_csv(TRAINING_DATA_FILE, index=False)

    # Guardar modelo
    joblib.dump(modelo, MODEL_FILE)

    modo_aprendizaje = False

    print("\n======================================")
    print("[IA] ISOLATION FOREST ENTRENADO")
    print(f"[IA] Muestras: {len(X)}")
    print(f"[IA] Modelo guardado en: {MODEL_FILE}")
    print("======================================\n")

    return True

def evaluar_modelo(muestras):

    if modelo is None:
        print("[EVALUACION] No hay modelo cargado.")
        return

    if not muestras:
        print("[EVALUACION] No hay muestras para evaluar.")
        return

    X = np.array(muestras, dtype=float)

    predicciones = modelo.predict(X)

    normales = int(np.sum(predicciones == 1))
    anomalias = int(np.sum(predicciones == -1))
    total = len(predicciones)

    porcentaje_anomalias = (anomalias / total) * 100

    print("\n======================================")
    print("[EVALUACION] RESULTADOS DEL MODELO")
    print(f"[EVALUACION] Total de muestras: {total}")
    print(f"[EVALUACION] Normales: {normales}")
    print(f"[EVALUACION] Anomalias: {anomalias}")
    print(
        f"[EVALUACION] Porcentaje de anomalias: "
        f"{porcentaje_anomalias:.2f}%"
    )
    print("======================================\n")
# =====================================================
# DETECCIÓN DE ANOMALÍAS
# =====================================================



def detectar_anomalias(ip, eventos):

    if modelo is None:
        print("[IA] No hay modelo cargado.")
        return

    caracteristicas = extraer_caracteristicas(eventos)
    X = np.array([caracteristicas], dtype=float)

    prediccion = modelo.predict(X)[0]
    puntuacion = modelo.decision_function(X)[0]

    if prediccion == -1:

        cumple_condiciones = (
            caracteristicas[0] >= IA_MINIMO_EVENTOS
            and caracteristicas[1] >= IA_MINIMO_FALLOS
            and caracteristicas[2] >= IA_MINIMO_ERRORES_4XX
        )

        nivel_evidencia = (
            "thresholds_met" if cumple_condiciones else "preliminary"
        )
        etiqueta_alerta = (
            "ALERTA IA" if cumple_condiciones else "ANOMALIA IA PRELIMINAR"
        )

        print("\n" + "=" * 55)
        print(f"[{etiqueta_alerta}] COMPORTAMIENTO ANOMALO DETECTADO")
        print(f"IP: {ip}")
        print(f"Puntuacion: {puntuacion:.4f}")
        print(f"Eventos: {caracteristicas[0]}")
        print(f"Fallos de login: {caracteristicas[1]}")
        print(f"Errores HTTP 4xx: {caracteristicas[2]}")
        print(f"Errores HTTP 5xx: {caracteristicas[3]}")
        print("=" * 55 + "\n")

        # Registrar siempre la alerta, aunque no se bloquee.
        registrar_alerta_ia(
            ip,
            puntuacion,
            caracteristicas,
            eventos,
            nivel_evidencia
        )

       
        # Protección de allowlist e infraestructura.
        if ip_en_allowlist(ip):
            print(f"[SOAR IA] Respuesta cancelada: IP protegida {ip}")
            registrar_evento_soar(
                ip,
                "block_ip",
                "skipped",
                "protected_ip_allowlist",
                puntuacion,
                caracteristicas,
                eventos
            )
            return

        # Evitar bloqueos repetidos.
        if ip in ips_bloqueadas:
            print(f"[SOAR IA] IP ya bloqueada: {ip}")
            registrar_evento_soar(
                ip,
                "block_ip",
                "skipped",
                "already_blocked",
                puntuacion,
                caracteristicas,
                eventos
            )
            return

        if not cumple_condiciones:
            print(
                f"[SOAR IA] Sin bloqueo: evidencias insuficientes "
                f"| Eventos: {caracteristicas[0]} "
                f"| Fallos: {caracteristicas[1]} "
                f"| HTTP 4xx: {caracteristicas[2]}"
            )

            registrar_evento_soar(
                ip,
                "block_ip",
                "rejected",
                "insufficient_evidence",
                puntuacion,
                caracteristicas,
                eventos
            )
            return

        print(f"[SOAR IA] Evidencias suficientes para evaluar bloqueo: {ip}")

        if IA_MODO_SIMULACION:
            print(
                f"[SOAR IA] SIMULACION: se bloquearia la IP {ip}"
            )

            registrar_evento_soar(
                ip,
                "block_ip",
                "simulated",
                "evidence_thresholds_met",
                puntuacion,
                caracteristicas,
                eventos
            )
            return

        if bloquear_ip_atacante(ip):
            ips_bloqueadas.add(ip)
            print(f"[SOAR IA] Respuesta automática ejecutada: {ip}")

            registrar_evento_soar(
                ip,
                "block_ip",
                "executed",
                "anomaly_and_thresholds_met",
                puntuacion,
                caracteristicas,
                eventos
            )
        else:
            print(f"[SOAR IA] No se pudo bloquear la IP: {ip}")

            registrar_evento_soar(
                ip,
                "block_ip",
                "failed",
                "webhook_error",
                puntuacion,
                caracteristicas,
                eventos
            )

    else:
        print(
            f"[IA] Comportamiento normal | "
            f"IP: {ip} | "
            f"Puntuacion: {puntuacion:.4f} | "
            f"Eventos: {caracteristicas[0]}"
        )




def registrar_alerta_ia(ip, puntuacion, caracteristicas, eventos=None, nivel_evidencia='preliminary'):

    eventos = eventos or []

    usuarios = list(dict.fromkeys(
        e.get("username")
        for e in eventos
        if e.get("username")
        and e.get("username") not in ("N/A", "unknown", "SOAR")
    ))

    endpoints = list(dict.fromkeys(
        e.get("endpoint")
        for e in eventos
        if e.get("endpoint")
    ))

    metodos = list(dict.fromkeys(
        e.get("method")
        for e in eventos
        if e.get("method")
    ))

    alerta = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_id": str(uuid.uuid4()),
        "event": "ai_anomaly",
        "source_ip": ip,
        "event_severity": (
            "high" if nivel_evidencia == "thresholds_met" else "medium"
        ),
        "evidence_level": nivel_evidencia,
        "status": "DETECTED",
        "detection_method": "Isolation Forest",
        "score": float(puntuacion),

        "username": ", ".join(usuarios) if usuarios else None,
        "endpoint": ", ".join(endpoints) if endpoints else None,
        "method": ", ".join(metodos) if metodos else None,

        "features": {
            "total_events": int(caracteristicas[0]),
            "failed_logins": int(caracteristicas[1]),
            "http_4xx": int(caracteristicas[2]),
            "http_5xx": int(caracteristicas[3]),
            "different_endpoints": int(caracteristicas[4]),
            "different_users": int(caracteristicas[5]),
            "average_response_time": float(caracteristicas[6]),
            "different_methods": int(caracteristicas[7])
        }
    }

    with open(LOG_FILE, "a", encoding="utf-8") as file:
        file.write(json.dumps(alerta) + "\n")




def registrar_evento_soar(
    ip,
    action,
    result,
    reason,
    score=None,
    features=None,
    eventos=None
):

    features = features or [0] * 8
    eventos = eventos or []

    # Las características proceden de extraer_caracteristicas()
    total = int(features[0])
    fallos = int(features[1])
    errores_4xx = int(features[2])
    errores_5xx = int(features[3])

    usuarios = list(dict.fromkeys(
        e.get("username")
        for e in eventos
        if e.get("username")
        and e.get("username") not in ("N/A", "unknown", "SOAR")
    ))

    endpoints = list(dict.fromkeys(
        e.get("endpoint")
        for e in eventos
        if e.get("endpoint")
    ))

    metodos = list(dict.fromkeys(
        e.get("method")
        for e in eventos
        if e.get("method")
    ))

    ultimo_evento = eventos[-1] if eventos else {}

    evento_soar = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_id": str(uuid.uuid4()),
        "event": "soar_response",
        "source_ip": ip,
        "event_severity": "medium",

        "action": action,
        "result": result,
        "reason": reason,

        "detection_method": "Isolation Forest",
        "score": float(score) if score is not None else None,

        "username": ", ".join(usuarios) if usuarios else None,
        "endpoint": ", ".join(endpoints) if endpoints else None,
        "method": ", ".join(metodos) if metodos else None,

        "failed_attempts": fallos,
        "http_4xx": errores_4xx,
        "http_5xx": errores_5xx,
        "total_events": total,

        "status_code": ultimo_evento.get("status_code")
    }

    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(evento_soar) + "\n")

    print(
        f"[SOAR] IP: {ip} | Resultado: {result} | "
        f"Motivo: {reason}"
    )


# =====================================================
# PROCESAMIENTO DE EVENTOS
# =====================================================

def procesar_evento(evento):
    if not isinstance(evento, dict):
        print(
            "[WARN] Evento inválido ignorado: "
            "se esperaba un objeto JSON."
        )
        return
    usuario = evento.get("username")

    if not isinstance(usuario, str):
        usuario = ""

    usuario = usuario.strip()

    usuario_valido = usuario not in ("", "N/A", "unknown", "SOAR")

    ip = evento.get("source_ip")
    status = evento.get("status")

    if not ip or ip == "unknown":
        return

    # Eventos de autenticación
    if status == "FAILED":

        ahora = time.time()

        # Correlación por IP dentro de una ventana temporal
        fallos_anteriores = len(fallos_por_ip[ip])

        fallos_por_ip[ip].append(ahora)

        fallos_por_ip[ip] = [
            t for t in fallos_por_ip[ip]
            if ahora - t <= VENTANA_IP_SEGUNDOS
        ]

        fallos_caducados = (
            fallos_anteriores + 1 - len(fallos_por_ip[ip])
        )

        intentos_fallidos[ip] = len(fallos_por_ip[ip])

        if fallos_caducados > 0:
            print(
                f"[INFO] Caducaron {fallos_caducados} intentos "
                f"de {ip} por superar la ventana de "
                f"{VENTANA_IP_SEGUNDOS} segundos"
            )

        print(
            f"[INFO] Fallo de login desde {ip} "
            f"(Total IP: {intentos_fallidos[ip]})"
        )

        # Correlación por combinación de IP y usuario
        if usuario_valido:
        
            clave_usuario = (ip, usuario)

            fallos_por_usuario[clave_usuario].append(ahora)

            fallos_por_usuario[clave_usuario] = [
                t for t in fallos_por_usuario[clave_usuario]
                if ahora - t <= VENTANA_USUARIO_SEGUNDOS
            ]

            eventos_fallidos_por_usuario[clave_usuario].append({
                "received_at": ahora,
                "event": evento.copy()
            })

            eventos_fallidos_por_usuario[clave_usuario] = [
                item for item in eventos_fallidos_por_usuario[clave_usuario]
                if ahora - item["received_at"] <= VENTANA_USUARIO_SEGUNDOS
            ]

            total_usuario = len(fallos_por_usuario[clave_usuario])

            print(
                f"[INFO] Fallo de login de {usuario} desde {ip} "
                f"(Total IP/usuario: {total_usuario})"
            )

            if total_usuario >= UMBRAL_FALLOS_USUARIO:
            
                ultima_alerta = ultima_alerta_usuario.get(clave_usuario, 0)

                if ahora - ultima_alerta >= COOLDOWN_ALERTA_USUARIO:
                
                    registrar_alerta_usuario(
                        usuario,
                        ip,
                        total_usuario,
                        [
                            item["event"]
                            for item in eventos_fallidos_por_usuario[clave_usuario]
                        ]
                    )

                    ultima_alerta_usuario[clave_usuario] = ahora

        # Respuesta tradicional por IP
        if (
            intentos_fallidos[ip] >= UMBRAL_FALLOS
            and ip not in ips_bloqueadas
        ):

            if ip_en_allowlist(ip):
                print(f"[SOAR] Bloqueo cancelado: IP protegida {ip}")

            elif SOAR_REGLAS_MODO_SIMULACION:
                print(f"[SOAR] SIMULACION: se bloquearia la IP {ip}")

            elif bloquear_ip_atacante(ip):
                ips_bloqueadas.add(ip)

    elif status == "BLOCKED":

        print(f"[WAF] Petición bloqueada desde {ip}")

    elif status == "SUCCESS":

        intentos_fallidos[ip] = 0
        fallos_por_ip[ip] = []

        if usuario_valido:
            clave_usuario = (ip, usuario)
            fallos_por_usuario[clave_usuario] = []
            eventos_fallidos_por_usuario[clave_usuario] = []
            ultima_alerta_usuario.pop(clave_usuario, None)

    # Excluir eventos administrativos, bloqueados y alertas IA
    if evento.get("event") in (
        "ip_blocked",
        "blocked_request",
        "ai_anomaly",
        "soar_response",
        "user_bruteforce_alert"
    ):
        return

    # Excluir comprobaciones de salud y consultas administrativas
    endpoint = evento.get("endpoint", "")

    if endpoint in ("/health", "/admin/blocked-ips"):
        return

    # Agregar eventos a la ventana de análisis
    eventos_por_ip[ip].append(evento)


# =====================================================
# CIERRE DE VENTANAS
# =====================================================

def procesar_ventanas():

    global ultima_ventana

    ahora = time.time()

    if ahora - ultima_ventana < VENTANA_SEGUNDOS:
        return

    for ip, eventos in list(eventos_por_ip.items()):

        if not eventos:
            continue

        # Excluir infraestructura de la deteccion IA
        if ip in IPS_INFRAESTRUCTURA:
            print(f"[IA] IP de infraestructura excluida: {ip}")
            eventos_por_ip[ip].clear()
            continue

        caracteristicas = extraer_caracteristicas(eventos)

        if modo_aprendizaje:

            excluir_muestra = False

            if ENTRENAMIENTO_EXCLUIR_FALLOS and caracteristicas[1] > 0:
                excluir_muestra = True

            if ENTRENAMIENTO_EXCLUIR_4XX and caracteristicas[2] > 0:
                excluir_muestra = True

            if ENTRENAMIENTO_EXCLUIR_5XX and caracteristicas[3] > 0:
                excluir_muestra = True

            if excluir_muestra:
                print(
                    f"[IA] Muestra excluida del entrenamiento | "
                    f"IP: {ip} | "
                    f"Fallos: {caracteristicas[1]} | "
                    f"HTTP 4xx: {caracteristicas[2]} | "
                    f"HTTP 5xx: {caracteristicas[3]}"
                )

            else:
                muestras_entrenamiento.append(caracteristicas)

                print(
                    f"[IA] Aprendiendo: {ip} | "
                    f"Eventos: {len(eventos)} | "
                    f"Muestras: {len(muestras_entrenamiento)}"
                )

                if len(muestras_entrenamiento) >= MINIMO_MUESTRAS:
                    entrenar_modelo()

        else:
            detectar_anomalias(ip, eventos)

        # Limpiar eventos despues de procesar cada IP
        eventos_por_ip[ip].clear()

    ultima_ventana = ahora

# =====================================================
# INICIO DEL SIEM
# =====================================================

def iniciar_siem():

    global modelo, modo_aprendizaje, ultimo_aviso_entrenamiento
    global IPS_INFRAESTRUCTURA

    print("======================================")
    print(" SIEM + SOAR + ISOLATION FOREST")
    print("======================================")

    # Resolver una sola vez las IPs de los servicios Docker.
    IPS_INFRAESTRUCTURA = resolver_ips_infraestructura()
    print(
        f"[CONFIG] IPs de infraestructura en caché: "
        f"{sorted(IPS_INFRAESTRUCTURA)}"
    )

    # Cargar modelo existente si está disponible
    if MODEL_FILE.exists():

        try:
            modelo = joblib.load(MODEL_FILE)
            modo_aprendizaje = False

            print("[IA] Modelo existente cargado correctamente.")
            print("[IA] Modo deteccion activado.")

        except Exception as e:

            modelo = None
            modo_aprendizaje = True

            print(f"[IA] Error cargando modelo: {e}")
            print("[IA] Se iniciara un nuevo aprendizaje.")

    else:

        modelo = None
        modo_aprendizaje = True

        print("[IA] No existe un modelo guardado.")
        print("[IA] Nuevo aprendizaje iniciado.")
    ultimo_heartbeat = 0
    while not os.path.exists(LOG_FILE):
        time.sleep(1)

    with open(LOG_FILE, "r", encoding="utf-8") as f:

        f.seek(0, 2)

        while True:

            linea = f.readline()
            ahora_heartbeat = time.time()

            if ahora_heartbeat - ultimo_heartbeat >= HEARTBEAT_INTERVAL:
                HEARTBEAT_FILE.touch()
                ultimo_heartbeat = ahora_heartbeat

            if not linea:

                procesar_ventanas()

                if modo_aprendizaje and time.time() - inicio >= TIEMPO_APRENDIZAJE:

                    if len(muestras_entrenamiento) >= MINIMO_MUESTRAS:
                        entrenar_modelo()

                    elif time.time() - ultimo_aviso_entrenamiento >= 60:

                        print(
                            f"[IA] Recopilando muestras: "
                            f"{len(muestras_entrenamiento)}/{MINIMO_MUESTRAS}"
                        )

                        ultimo_aviso_entrenamiento = time.time()

                time.sleep(0.05)
                continue

            try:
                evento = json.loads(linea.strip())

            except json.JSONDecodeError:
                print("[WARN] Línea JSON inválida ignorada.")
                continue

            try:
                procesar_evento(evento)

            except (TypeError, ValueError, KeyError) as e:
                print(
                    f"[WARN] Error procesando evento ignorado: {e}"
                )
                continue


if __name__ == "__main__":
    iniciar_siem()
