import time
import json
import os

LOG_FILE = "/logs/security.log"
UMBRAL_FALLOS = 3  # A los 3 fallos consideramos que es un ataque

intentos_fallidos = {}
ips_alertadas = set()

print("[*] SIEM en Python iniciado. Monitorizando logs en tiempo real...")

while not os.path.exists(LOG_FILE):
    time.sleep(1)

with open(LOG_FILE, "r") as f:
    # Nos vamos al final del archivo para leer solo eventos nuevos
    f.seek(0, 2)
    
    while True:
        linea = f.readline()
        if not linea:
            time.sleep(0.2)
            continue
            
        try:
            evento = json.loads(linea.strip())
            ip = evento.get("source_ip")
            status = evento.get("status")
            user = evento.get("username")

            if status == "FAILED":
                intentos_fallidos[ip] = intentos_fallidos.get(ip, 0) + 1
                print(f"[INFO] Fallo de login detectado desde {ip} (Total: {intentos_fallidos[ip]})")

                # REGLA DE DETECCIÓN DEL SIEM
                if intentos_fallidos[ip] >= UMBRAL_FALLOS and ip not in ips_alertadas:
                    print("\n" + "="*50)
                    print("🚨 [ALERTA CRÍTICA - FUERZA BRUTA DETECTADA] 🚨")
                    print(f"IP Atacante: {ip} | Usuario objetivo: {user}")
                    print("="*50 + "\n")
                    ips_alertadas.add(ip)

            elif status == "SUCCESS":
                if ip in ips_alertadas:
                    print(f"💀 [INCIDENTE GRAVE] La IP atacante {ip} ha conseguido entrar como '{user}'!")
                else:
                    intentos_fallidos[ip] = 0

        except json.JSONDecodeError:
            pass
EOF
