# Estado del proyecto — Blue Team SIEM/SOAR

**Última actualización:** 23/12/2026  
**Objetivo de la próxima sesión:** retomar el proyecto desde el estado actual sin repetir trabajo ni modificar componentes que ya funcionan.

## 1. Proyecto y repositorio

- Carpeta local: `C:\Users\Romen\Desktop\agenteCohere\lab-blue-team`
- Repositorio: https://github.com/romentoss/lab-blue-team.git
- Rama de trabajo: `main`
- Stack: Docker Compose, Node.js/Express, Python, scikit-learn y React/Vite.
- El usuario trabaja principalmente en PowerShell y prefiere instrucciones claras, paso a paso y sin demasiadas tareas simultáneas.

## 2. Estado al cerrar la última sesión

El laboratorio estaba funcionando correctamente antes de apagarlo:

- Contenedores `api`, `atacante`, `siem` y `victima` estaban en estado `Up`.
- API: `http://localhost:3001`
- Aplicación víctima: `http://localhost:3000`
- Health API: `http://localhost:3001/api/health`
- Health víctima: `http://localhost:3000/health`

Se indicó apagarlo con:

```powershell
docker compose down
```

Esto detiene y elimina los contenedores y la red de Compose, pero conserva los archivos del proyecto y los datos guardados en carpetas montadas. **No usar** `docker compose down -v` ni `docker system prune` para el apagado normal.

Para volver a levantarlo:

```powershell
docker compose up -d
docker compose ps
```

Si algún servicio tarda en arrancar, revisar sus logs antes de hacer cambios:

```powershell
docker compose logs --tail 80
```

## 3. Arquitectura

Servicios definidos en `docker-compose.yml`:

- `victima`: aplicación Express en el puerto 3000. Registra telemetría y aplica bloqueos WAF.
- `atacante`: contenedor para generar tráfico de laboratorio.
- `siem`: detector Python que lee `/logs/security.log`, agrupa eventos por ventanas y ejecuta reglas e Isolation Forest.
- `api`: API Express en el puerto 3001 que expone eventos y endpoints para el dashboard y WAF.

Red Docker: `red-laboratorio`, subnet `172.18.0.0/16`.

IPs observadas en la red:
- `172.18.0.1`: gateway/host Docker.
- `172.18.0.2`: atacante.
- `172.18.0.3`: víctima.
- `172.18.0.5`: SIEM.
- `172.18.0.6`: API.
- `172.18.0.4` fue un contenedor auxiliar temporal; no asumir que siempre existe.

## 4. Funcionalidades implementadas

### Aplicación víctima y WAF
- Telemetría HTTP y eventos de login en `app/logs/security.log` (JSONL).
- Bloqueo de IP mediante endpoint administrativo protegido por token.
- Desbloqueo de IP mediante endpoint administrativo protegido por token.
- Persistencia de IP bloqueadas en `app/data/blocked-ips.json`.
- El volumen `./app:/usr/src/app` permite conservar ese archivo en el host.
- La persistencia se probó reiniciando el contenedor.

### SIEM
- Regla tradicional que responde tras tres fallos; se pidió mantenerla sin cambios.
- Isolation Forest con ocho características:
  1. total de eventos
  2. fallos de login
  3. errores HTTP 4xx
  4. errores HTTP 5xx
  5. endpoints distintos
  6. usuarios distintos
  7. tiempo medio de respuesta
  8. métodos HTTP distintos
- Ventanas de 60 segundos.
- Exclusión de IPs de infraestructura de la detección IA en `procesar_ventanas()`.
- Entrenamiento configurado para excluir muestras con fallos y errores HTTP 4xx/5xx.
- La respuesta SOAR basada en IA debe permanecer en **modo simulación**.

### API
- `GET /api/health`
- `GET /api/events`
- `GET /api/waf/blocked-ips`
- `POST /api/waf/unblock-ip`
- Se comunica con la víctima por la red Docker interna y utiliza `SOAR_TOKEN` desde el entorno.

### Dashboard React
- Paneles Dashboard, SIEM, IA, SOAR, WAF y Eventos.
- `EventsTable.jsx`: filtros por severidad, búsqueda y fechas, con botón para limpiar.
- `WAFPanel.jsx`: IP bloqueadas activas, desbloqueo desde el dashboard e historial de solicitudes bloqueadas.
- `SOARPanel.jsx`: IP activas, estadísticas e historial ampliado de respuestas SOAR, incluidas decisiones simuladas/rechazadas/ejecutadas/fallidas.
- El frontend consulta la API cada cinco segundos.

## 5. Estado de Machine Learning: pendiente de evaluación seria

Hay un modelo activo y un modelo experimental, pero **no se ha demostrado que el detector IA tenga rendimiento fiable**.

- Modelo activo: `siem/models/isolation_forest.joblib`.
- Copia de seguridad: `siem/models/isolation_forest_backup.joblib`.
- Modelo experimental: `siem/models/isolation_forest_experimental.joblib`.
- Dataset experimental sintético: `siem/models/muestras_experimentales.csv`.
- Se compararon escenarios sintéticos y se obtuvo una exactitud del 50%, con recall del 20% para la clase sospechosa. Las etiquetas eran supuestas y el conjunto tenía solo diez escenarios: no es una evaluación representativa.
- El modelo experimental reconoce algunos escenarios normales, pero clasifica como normales varios escenarios con fallos y errores HTTP.
- `siem/recolectar_muestras.py` agrupaba el histórico completo por IP y no por ventanas temporales; el CSV resultante no debe usarse para entrenar.
- No continuar ahora con experimentos de ML: el usuario decidió estabilizar el proyecto y publicarlo primero.

**Regla de seguridad:** no activar bloqueo automático IA en modo real ni sustituir el modelo activo sin un plan de evaluación y rollback. No sobrescribir los modelos existentes sin confirmación.

## 6. Archivos experimentales excluidos de Git

El `.gitignore` de la raíz se actualizó para excluir datasets/modelos locales y scripts experimentales, entre ellos:

- `siem/models/*.joblib`
- `siem/models/*.csv`
- `siem/detector_backup.py`
- `siem/entrenar_experimental.py`
- `siem/comparar_modelos.py`
- `siem/evaluar_modelo.py`
- `siem/evaluacion_datos.py`
- `siem/recolectar_muestras.py`

No quitar estas exclusiones sin revisar qué archivos se quieren publicar.

## 7. Últimos cambios de código preparados

Antes de la última sesión, `git status --short` mostraba:

```text
 M .gitignore
 M frontend/src/components/EventsTable.jsx
 M frontend/src/components/SOARPanel.jsx
 M siem/detector.py
```

Se preparó un README actualizado que describe las funciones ya implementadas y deja la evaluación representativa del ML como pendiente. El usuario recibió el contenido para sustituir el `README.md` de la raíz, pero **no confirmó todavía que lo guardara**.

Se indicó ejecutar:

```powershell
git add .
git commit -m "feat: update Blue Team SIEM SOAR dashboard and documentation"
git push origin main
```

**No consta que estos comandos se hayan ejecutado ni que el push haya terminado correctamente.** Al retomar, comprobar primero:

```powershell
git status --short
git log -1 --oneline
```

Si los cambios siguen sin commit, comprobar el estado, confirmar que `README.md` está actualizado y que no se van a añadir secretos o archivos locales. Después hacer `git add .`, commit y push. No afirmar que está publicado hasta comprobar la salida correcta de `git push`.

## 8. Seguridad y precauciones

- No mostrar ni pegar el contenido completo de `docker compose config`: puede revelar variables secretas.
- No incluir `.env`, tokens, contraseñas ni credenciales en Git.
- Se detectó anteriormente una contraseña de laboratorio escrita directamente en `app/index.js`; conviene moverla a una variable de entorno y rotarla si fuera una credencial real.
- No repetir ni publicar el valor de `SOAR_TOKEN`. Si el token visto en sesiones anteriores era real, rotarlo.
- El chequeo previo de secretos se hizo sobre el diff de aquella sesión, no sobre todo el historial/repositorio.
- No excluir indiscriminadamente todas las IP privadas: la red Docker usa IP privadas y hay que distinguir atacante e infraestructura.
- La IP `172.18.0.6` es la API y genera consultas legítimas a `/admin/blocked-ips`; no debe ser bloqueada por la IA.
- Mantener `IA_MODO_SIMULACION = True`.
- No cambiar la regla tradicional de tres fallos sin hablarlo antes.

## 9. Próximos pasos recomendados

1. Confirmar si el README actualizado se guardó.
2. Confirmar si el commit y el push se realizaron.
3. Si no se publicaron, terminar el commit/push y verificar GitHub.
4. En una sesión posterior, revisar secretos y configuración para publicación segura.
5. Más adelante, diseñar una evaluación ML con tráfico controlado real, ventanas temporales etiquetadas y separación entre entrenamiento y prueba.
6. Solo después de validar el detector, reconsiderar cualquier respuesta SOAR automática basada en IA.

## 10. Cómo retomar

Al comenzar la próxima conversación, adjuntar este archivo y decir:

> Continuamos con el proyecto Blue Team SIEM/SOAR. Lee el estado del proyecto y ayúdame a comprobar primero si el README, commit y push quedaron hechos. No repitas tareas ya completadas y avancemos paso a paso.
