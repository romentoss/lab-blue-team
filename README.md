# 🛡️ Blue Team & SOAR Lab en Docker

Laboratorio contenerizado diseñado para practicar detección de amenazas, análisis de telemetría y respuesta automatizada a incidentes (SOAR) aplicando desarrollo con **Node.js** y **Python**.

## 🏗️ Arquitectura del Laboratorio

El entorno despliega una red aislada en Docker con los siguientes servicios:

1. **Víctima (`Node.js` / Express):** API de autenticación que genera registros de auditoría estructurados en formato `JSON` (`security.log`).
2. **Atacante (`Alpine Linux`):** Contenedor aislado utilizado para simular ataques de fuerza bruta (*Credential Stuffing*) mediante scripts.
3. **Motor SIEM (`Python`):** Monitoriza los logs en tiempo real con reglas de correlación para detectar patrones de ataque e intrusiones confirmadas.
4. **Respuesta SOAR (`Python` + `Node.js`):** *(En desarrollo)* Bloqueo automático de IPs maliciosas tras superar el umbral de detección.

## 🚀 Cómo levantar el entorno

```bash
# Levantar los contenedores en segundo plano
docker compose up -d

# Monitorizar las alertas del SIEM en tiempo real
docker logs -f lab-blue-team-siem-1
```

## 🎯 Objetivos de aprendizaje
* Estructuración de *logs* de seguridad para ingesta en SIEM.
* Detección de anomalías basadas en comportamiento y frecuencia.
* Automatización de defensa activa y contención de incidentes.
