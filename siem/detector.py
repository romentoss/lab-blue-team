import time
import json
import os
import urllib.request

LOG_FILE = "/logs/security.log"
SOAR_WEBHOOK_URL = "http://victima:3000/admin/block-ip"
SOAR_TOKEN = os.environ["SOAR_TOKEN"]
UMBRAL_FALLOS = 3

intentos_fallidos = {}
ips_bloqueadas = set()

def bloquear_ip_atacante(ip):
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
                print(f"🛡️ [ACCIÓN SOAR] Orden de bloqueo ejecutada con éxito contra {ip}")
    except Exception as e:
        print(f"[ERROR SOAR] No se pudo bloquear la IP {ip}: {e}")

print("[*] SIEM + SOAR en Python iniciado. Defensa activa activada...")

while not os.path.exists(LOG_FILE):
    time.sleep(1)

with open(LOG_FILE, "r") as f:
    f.seek(0, 2)
    
    while True:
        linea = f.readline()
        if not linea:
            time.sleep(0.05)
            continue
            
        try:
            evento = json.loads(linea.strip())
            ip = evento.get("source_ip")
            status = evento.get("status")
            user = evento.get("username")

            if status == "FAILED":
                intentos_fallidos[ip] = intentos_fallidos.get(ip, 0) + 1
                print(f"[INFO] Fallo de login desde {ip} (Total: {intentos_fallidos[ip]})")

                if intentos_fallidos[ip] >= UMBRAL_FALLOS and ip not in ips_bloqueadas:
                    print("\n" + "="*50)
                    print(f"🚨 [ALERTA CRÍTICA - FUERZA BRUTA DETECTADA] 🚨")
                    print(f"IP Atacante: {ip} | Ejecutando contención automática...")
                    print("="*50)
                    resultado = bloquear_ip_atacante(ip)

                    if resultado:
                        ips_bloqueadas.add(ip)
                    ips_bloqueadas.add(ip)

            elif status == "BLOCKED":
                print(f"⛔ [WAF] Petición rechazada desde IP bloqueada: {ip}")

            elif status == "SUCCESS":
                if ip in ips_bloqueadas:
                    print(f"💀 [BRECHA] La IP {ip} logró entrar antes del bloqueo!")
                else:
                    intentos_fallidos[ip] = 0

        except json.JSONDecodeError:
            pass