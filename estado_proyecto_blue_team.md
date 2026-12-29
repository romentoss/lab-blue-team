# Estado del proyecto — Blue Team SIEM/SOAR

**Última actualización:** 24/12/2026
**Objetivo:** mantener el estado real del proyecto, evitar repetir trabajo y terminar la publicación en GitHub.

## 1. Proyecto y repositorio

- Carpeta local: `C:\Users\Romen\Desktop\agenteCohere\lab-blue-team`
- Repositorio: https://github.com/romentoss/lab-blue-team.git
- Rama: `main`
- Stack: Docker Compose, Node.js/Express, Python, scikit-learn y React/Vite.
- Entorno de trabajo: Windows y PowerShell.
- El usuario está aprendiendo ciberseguridad y prefiere instrucciones claras, paso a paso y agrupadas cuando sea conveniente.

## 2. Estado general

El laboratorio dispone de los componentes principales de un entorno Blue Team SIEM/SOAR.

Funcionalidades implementadas y probadas:

- Registro de telemetría HTTP y autenticaciones.
- Detección SIEM basada en reglas.
- Correlación de intentos fallidos por IP.
- Correlación de intentos fallidos por usuario entre diferentes IP.
- Allowlist de infraestructura.
- Bloqueo y desbloqueo de IP mediante SOAR.
- Caducidad automática de bloqueos después de 15 minutos.
- Persistencia de bloqueos y expiración.
- Protección WAF mediante respuestas HTTP 403.
- Dashboard React con eventos, alertas, filtros e historial SOAR.
- Evaluación experimental comparativa de modelos ML.

**Limitación general:** el proyecto es funcional como laboratorio educativo. No está validado como sistema de seguridad de producción. El modelo ML no debe utilizarse para bloquear automáticamente.

## 3. Arquitectura

Servicios definidos en `docker-compose.yml`:

- `victima`: aplicación Express en el puerto 3000. Registra telemetría y aplica bloqueos WAF.
- `atacante`: contenedor para generar tráfico de laboratorio.
- `siem`: detector Python que lee `/logs/security.log`, agrupa eventos por ventanas y ejecuta reglas e Isolation Forest.
- `api`: API Express en el puerto 3001 que expone eventos y endpoints para el dashboard y WAF.

Red Docker: `red-laboratorio`, subnet `172.18.0.0/16`.

IPs observadas:

- `172.18.0.1`: gateway Docker.
- `172.18.0.2`: atacante.
- `172.18.0.3`: víctima.
- `172.18.0.5`: SIEM.
- `172.18.0.6`: API.
- `172.18.0.4`: contenedor auxiliar observado anteriormente; no asumir que siempre existe.

## 4. Funcionalidades implementadas

### 4.1 Aplicación víctima y WAF

Archivo principal: `app/index.js`.

- Telemetría HTTP y eventos de login en `app/logs/security.log` (JSONL).
- Bloqueo de IP mediante endpoint administrativo protegido por token.
- Desbloqueo manual de IP mediante endpoint administrativo.
- Persistencia de IP bloqueadas en `app/data/blocked-ips.json`.
- Recuperación de bloqueos tras reiniciar el servicio.
- Protección de IP de infraestructura.
- Respuesta HTTP 403 para IP protegidas cuando se intenta bloquearlas.
- Caducidad automática de bloqueos.

### 4.2 Caducidad automática de bloqueos

<badge color="success">Implementada y probada</badge>

Configuración:

```javascript
const BLOCK_DURATION_MS = 15 * 60 * 1000;
```

Comportamiento:

- Cada bloqueo tiene una fecha de expiración (`expiresAt`).
- La duración normal del bloqueo es de 15 minutos.
- Un temporizador comprueba los bloqueos cada 10 segundos.
- Al expirar, la IP se elimina de la lista de bloqueadas.
- La expiración se guarda junto con los datos persistidos.
- Se mantiene la compatibilidad con el formato anterior de almacenamiento.
- Los bloqueos expirados no se recuperan como activos después de reiniciar el servicio.
- Se conserva el desbloqueo manual desde el dashboard.

**Prueba realizada:** se modificó temporalmente la expiración a 20 segundos, se reinició el contenedor y se comprobó que la IP desaparecía del archivo JSON después de esperar 25 segundos.

La configuración definitiva volvió a ser de 15 minutos.

### 4.3 SIEM

Archivo principal: `siem/detector.py`.

- Monitorización de logs en tiempo real.
- Ventanas temporales de 60 segundos.
- Detección tradicional de fuerza bruta por IP.
- Correlación de fallos por usuario.
- Generación de alertas de seguridad.
- Exclusión de eventos de respuesta para evitar bucles de procesamiento.
- Allowlist de direcciones IP de infraestructura.
- Integración con Isolation Forest.
- Respuestas SOAR tradicionales basadas en reglas.

#### Correlación de fuerza bruta por usuario

<badge color="success">Implementada y probada</badge>

Configuración:

- Umbral: 3 fallos.
- Ventana temporal: 60 segundos.
- Cooldown de alertas: 60 segundos.

Comportamiento:

- Agrupa intentos fallidos por nombre de usuario.
- Permite detectar intentos distribuidos entre distintas IP.
- Genera un evento `user_bruteforce_alert`.
- Registra usuario, IP de origen, número de fallos, método de detección y severidad.
- Limpia los fallos acumulados cuando se produce un login correcto.
- Excluye las alertas generadas de las muestras utilizadas para aprender el comportamiento normal.

**Prueba realizada:** se enviaron tres intentos fallidos para el mismo usuario desde dos IP de documentación diferentes (`198.51.100.10` y `203.0.113.20`). Se generó correctamente la alerta después del tercer fallo.

El dashboard mostró la alerta y los eventos relacionados.

#### Allowlist de infraestructura

<badge color="success">Implementada</badge>

IPs protegidas en el SIEM:

- Gateway: `172.18.0.1`.
- Víctima: `172.18.0.3`.
- SIEM: `172.18.0.5`.
- API: `172.18.0.6`.

Las IP protegidas no deben ser bloqueadas por las detecciones tradicionales ni por el flujo de anomalías IA.

La aplicación víctima también valida las IP protegidas antes de ejecutar un bloqueo administrativo.

### 4.4 Machine Learning

Modelo activo:

`siem/models/isolation_forest.joblib`

Características utilizadas:

1. Total de eventos.
2. Fallos de login.
3. Errores HTTP 4xx.
4. Errores HTTP 5xx.
5. Endpoints distintos.
6. Usuarios distintos.
7. Tiempo medio de respuesta.
8. Métodos HTTP distintos.

Configuración general:

- Ventanas de 60 segundos.
- Isolation Forest.
- Exclusión de IP de infraestructura.
- IA en modo simulación para las decisiones SOAR.

#### Evaluación comparativa completada

<badge color="success">Prueba experimental ejecutada</badge>

Archivo reproducible:

`siem/evaluacion_ml_completa.py`

Documento de resultados:

`EVALUACION_ML.md`

Dataset sintético generado localmente:

`siem/models/evaluacion_ml_dataset.csv`

Características de la evaluación:

- 1.440 ventanas sintéticas.
- 360 normales.
- 1.080 sospechosas.
- Cuatro escenarios: normal, fuerza bruta, escaneo y errores de servidor.
- Ventanas de 60 segundos.
- Separación de entrenamiento y evaluación por `session_id`.
- 234 ventanas normales utilizadas para entrenar el modelo experimental.
- 432 ventanas utilizadas para evaluar.

#### Resultados

| Métrica | Modelo actual | Modelo experimental |
|---|---:|---:|
| Accuracy | 70,8 % | 69,4 % |
| Precision sospechosos | 70,8 % | 89,2 % |
| Recall sospechosos | 100 % | 64,7 % |
| F1 sospechosos | 82,9 % | 75,0 % |
| Falsos positivos | 126 | 24 |
| Falsos negativos | 0 | 108 |

#### Interpretación

El modelo actual clasificó todas las ventanas de evaluación como sospechosas. Aunque obtuvo un recall del 100 %, produjo 126 falsos positivos.

El modelo experimental redujo los falsos positivos a 24 y consiguió una precisión del 89,2 % para la clase sospechosa, pero dejó sin detectar 108 ventanas sospechosas.

Ninguno de los modelos está validado para producción.

#### Decisión técnica

- Mantener el modelo actual sin modificaciones.
- Conservar el experimental como candidato.
- Mantener activas las reglas tradicionales SIEM.
- Utilizar las detecciones ML como apoyo para generar alertas.
- No activar bloqueos automáticos basados exclusivamente en ML.

**Limitación:** los datos son sintéticos y las etiquetas están definidas por escenario. La evaluación es reproducible, pero no equivale a una validación independiente con tráfico real.

### 4.5 API REST

Archivo principal: `api/server.js`.

Endpoints:

- `GET /api/health`
- `GET /api/events`
- `GET /api/waf/blocked-ips`
- `POST /api/waf/unblock-ip`

La API se comunica con la víctima por la red Docker interna y utiliza `SOAR_TOKEN` desde las variables de entorno.

### 4.6 Dashboard React

Ubicación: `frontend/src/`.

Componentes principales:

- `EventsTable.jsx`
- `WAFPanel.jsx`
- `SOARPanel.jsx`

Características:

- Paneles Dashboard, SIEM, IA, SOAR, WAF y Eventos.
- Tabla de eventos de seguridad.
- Filtros por severidad y fechas.
- Búsqueda por IP.
- Búsqueda por usuario.
- Búsqueda por evento.
- Búsqueda por método de detección.
- Visualización de intentos de autenticación.
- Alertas de fuerza bruta por usuario.
- Historial ampliado de respuestas SOAR.
- Diferenciación entre respuestas simuladas, rechazadas, ejecutadas y fallidas.
- Consulta de IP bloqueadas.
- Desbloqueo manual desde el dashboard.
- Actualización periódica cada cinco segundos.

La interfaz se visualizó correctamente durante las pruebas.

No consta una última ejecución confirmada de `npm run build`; realizarla antes de considerar terminada la publicación.

## 5. Archivos y Git

Repositorio:

`https://github.com/romentoss/lab-blue-team.git`

Rama:

`main`

Último commit confirmado anteriormente:

`df305f6 feat: update Blue Team SIEM SOAR dashboard and documentation`

No hay confirmación de que el último conjunto de cambios y el README actualizado se hayan publicado.

### Archivos que se prepararon para el siguiente commit

- `app/index.js`
- `frontend/src/components/EventsTable.jsx`
- `frontend/src/components/SOARPanel.jsx`
- `siem/detector.py`
- `siem/evaluacion_ml_completa.py`
- `EVALUACION_ML.md`
- `README.md`

Archivo local que NO se debe publicar:

- `estado_proyecto_blue_team.md`

Este documento sirve como contexto de trabajo local.

### `.gitignore`

Se añadieron exclusiones para:

- `siem/models/*.joblib`
- `siem/models/*.csv`
- `siem/detector_backup.py`
- `siem/entrenar_experimental.py`
- `siem/comparar_modelos.py`
- `siem/evaluar_modelo.py`
- `siem/evaluacion_datos.py`
- `siem/recolectar_muestras.py`

No subir modelos ni datasets locales.

### Estado de publicación pendiente de confirmar

Primero ejecutar:

```powershell
git status --short
git log -1 --oneline
```

Comprobar si README y el resto de cambios están guardados y si existe algún commit posterior.

No asumir que el commit o el push se han realizado.

Si los cambios siguen pendientes, revisar los archivos y preparar el commit incluyendo únicamente los archivos deseados.

Mensaje de commit propuesto:

```text
feat: enhance SIEM SOAR detection and ML evaluation
```

Después:

```powershell
git push origin main
```

Confirmar el resultado antes de indicar que el proyecto está publicado.

## 6. Seguridad y precauciones

- No mostrar el contenido completo de `docker compose config`, porque puede revelar variables secretas.
- No subir `.env`, tokens, contraseñas ni credenciales.
- Se detectó anteriormente una contraseña de laboratorio escrita directamente en `app/index.js`. Comprobar que se haya sustituido por una variable de entorno antes de publicar.
- Rotar cualquier credencial real que haya podido quedar expuesta.
- No compartir el valor de `SOAR_TOKEN`.
- No subir `estado_proyecto_blue_team.md`.
- No publicar modelos `.joblib` ni datasets `.csv`.
- No bloquear IP de infraestructura.
- Mantener `IA_MODO_SIMULACION = True`.
- No cambiar la regla tradicional de tres fallos sin confirmación.
- No activar bloqueos automáticos basados exclusivamente en IA.

## 7. Próximos pasos

### Prioridad inmediata: cerrar la publicación

1. Comprobar `git status --short`.
2. Comprobar `git log -1 --oneline`.
3. Confirmar que el README actualizado está guardado.
4. Revisar credenciales y archivos que se van a publicar.
5. Ejecutar `git diff --check`.
6. Comprobar sintaxis de Node.js y Python.
7. Ejecutar `npm run build` en `frontend`.
8. Preparar el commit con los archivos seleccionados.
9. Ejecutar `git push origin main`.
10. Confirmar que el repositorio está actualizado.

### Mejoras futuras

- Realizar una prueba integral del flujo SIEM → alerta → SOAR → WAF.
- Validar el ML con tráfico real independiente y etiquetas verificadas.
- Revisar la gestión de IP de infraestructura cuando cambie la red Docker.
- Mejorar la configuración de credenciales mediante variables de entorno.
- Documentar pruebas de integración y limitaciones del laboratorio.

## 8. Cómo retomar el proyecto

Al comenzar la próxima sesión, indicar:

> Continuamos con el proyecto Blue Team SIEM/SOAR. Lee el estado actualizado. Primero comprueba si el README, commit y push quedaron hechos. La correlación por usuario, allowlist y caducidad automática de 15 minutos ya están implementadas y probadas. No repitas esas tareas. Vamos a cerrar la publicación paso a paso.