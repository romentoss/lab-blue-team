# 🛡️ Blue Team & SOAR Lab en Docker

Laboratorio de ciberseguridad defensiva (Blue Team) diseñado para practicar la detección de amenazas, el análisis de telemetría y la respuesta automatizada a incidentes (SOAR), utilizando **Docker, Node.js, Python, Scikit-learn y React**.

El proyecto simula un pequeño entorno SOC (*Security Operations Center*) que permite generar actividad sospechosa, analizar eventos de seguridad, detectar anomalías mediante Machine Learning y visualizar alertas y respuestas desde un dashboard.

## 🏗️ Arquitectura del laboratorio

El entorno despliega una red aislada mediante Docker Compose con los siguientes servicios:

1. **🖥️ Víctima (`Node.js / Express`):** Aplicación web que genera registros de auditoría estructurados en formato JSON (`security.log`).
2. **⚔️ Atacante (`Alpine Linux`):** Contenedor utilizado para simular actividad sospechosa y realizar pruebas controladas.
3. **🔍 Motor SIEM (`Python`):** Monitoriza los logs y aplica reglas de detección y correlación.
4. **🧠 Motor de IA (`Scikit-learn`):** Utiliza Isolation Forest para identificar comportamientos anómalos.
5. **🤖 Respuesta SOAR (`Python + Node.js`):** Evalúa y ejecuta acciones de respuesta mediante reglas y detecciones de anomalías.
6. **🛡️ WAF (`Node.js / Express`):** Intercepta solicitudes procedentes de direcciones IP bloqueadas.
7. **🔌 API REST (`Node.js / Express`):** Expone eventos de seguridad y funcionalidades de gestión del WAF.
8. **📊 Dashboard (`React / Vite`):** Permite visualizar eventos, estadísticas, alertas de IA y gestionar direcciones IP bloqueadas.

## ⚙️ Tecnologías utilizadas

- 🐳 Docker y Docker Compose
- 🟢 Node.js y Express
- 🐍 Python 3.11
- 🧠 Scikit-learn e Isolation Forest
- 📈 NumPy y Pandas
- ⚛️ React y Vite
- 🔌 API REST
- 📄 Logs estructurados JSON
- 💾 Persistencia mediante archivos JSON

## 🚀 Cómo levantar el entorno

### 1. Clonar el repositorio

```bash
git clone https://github.com/romentoss/lab-blue-team.git
cd lab-blue-team
```

### 2. Configurar las variables de entorno

Crear el archivo `.env` a partir del ejemplo:

```bash
cp .env.example .env
```

Configurar valores propios y seguros para:

- `SOAR_TOKEN`: token compartido entre SIEM, API y aplicación víctima.
- `ADMIN_USERNAME`: usuario de administración.
- `ADMIN_PASSWORD`: contraseña de administración.

No utilizar los valores ficticios del ejemplo como credenciales definitivas. Nunca subir `.env` a GitHub.

Las variables `ADMIN_USERNAME` y `ADMIN_PASSWORD` se utilizan tanto en la
aplicación víctima como en la API para proteger las operaciones administrativas.
El desbloqueo manual de IP desde el panel WAF solicita estas credenciales mediante
autenticación HTTP Basic. La consulta de IP bloqueadas y los eventos del dashboard
siguen disponibles sin autenticación.

Esta autenticación está pensada para el laboratorio local. No expongas la API
fuera de localhost ni utilices HTTP Basic en una red no confiable sin HTTPS.

Para configurar el frontend, se puede crear `frontend/.env`:

```bash
cp frontend/.env.example frontend/.env
```

`VITE_API_URL` se utiliza en `App.jsx` y `WAFPanel.jsx`. Actualmente `SOARPanel.jsx` mantiene fija la URL `http://localhost:3001`.

### 3. Levantar los contenedores

```bash
docker compose up -d --build
```

### 4. Comprobar los servicios

```bash
docker compose ps
```

### 5. Monitorizar el SIEM

```bash
docker compose logs -f siem
```

### 6. Consultar la API REST

- Estado de la API: `http://localhost:3001/api/health`
- Eventos de seguridad: `http://localhost:3001/api/events`

### 7. Iniciar el dashboard React

Desde la carpeta `frontend`:

```bash
cd frontend
npm install
npm run dev
```

Abrir en el navegador:

`http://localhost:5173`

## 🔍 Funcionalidades implementadas

### 📡 Monitorización y registro de eventos

- Registro de solicitudes HTTP.
- Registro de intentos de autenticación.
- Identificación de IP de origen.
- Registro de códigos de respuesta HTTP.
- Medición del tiempo de respuesta.
- Generación de logs estructurados en JSON.
- Monitorización continua de eventos.

### 🔎 Detección SIEM

- Monitorización de logs en tiempo real.
- Detección de múltiples intentos de autenticación fallidos.
- Análisis de eventos mediante ventanas temporales.
- Correlación de eventos por dirección IP.
- Correlación de fallos de autenticación por usuario entre diferentes direcciones IP.
- Generación de alertas de seguridad.
- Exclusión de eventos de respuesta para evitar bucles de procesamiento.
- Allowlist de direcciones IP de infraestructura.
- Validación defensiva de los eventos recibidos.
- Rechazo controlado de eventos que no sean objetos JSON válidos.
- Gestión de líneas JSON corruptas sin interrumpir la monitorización.
- Conversión segura de códigos de estado HTTP.
- Gestión controlada de errores durante el procesamiento individual de eventos.
- Separación del arranque del SIEM respecto a la importación del módulo.

La correlación por usuario permite identificar patrones de fuerza bruta incluso cuando los intentos fallidos proceden de diferentes direcciones IP.

### 🧠 Detección de anomalías mediante IA

Implementación de un modelo **Isolation Forest** para identificar comportamientos diferentes al tráfico habitual.

El modelo analiza ocho características:

- Número total de eventos.
- Intentos de autenticación fallidos.
- Respuestas HTTP 4xx.
- Respuestas HTTP 5xx.
- Número de endpoints diferentes.
- Número de usuarios diferentes.
- Tiempo medio de respuesta.
- Número de métodos HTTP diferentes.

Características adicionales:

- Entrenamiento inicial mediante muestras de actividad.
- Persistencia del modelo entrenado.
- Detección de anomalías por dirección IP.
- Análisis de eventos agrupados en ventanas temporales.
- Registro de alertas `ai_anomaly`.
- Registro de la puntuación del modelo y las características analizadas.
- Exclusión de direcciones IP de infraestructura.
- Evaluación experimental de modelos y escenarios de comportamiento.

El sistema permite identificar patrones anómalos incluso cuando no se alcanzan los umbrales de las reglas tradicionales.

**Nota:** El modelo está diseñado para experimentación y aprendizaje. Los resultados de la evaluación sintética no permiten afirmar que tenga un rendimiento suficiente para producción.

### 🤖 Respuesta automatizada SOAR

- Comunicación entre el SIEM y la aplicación víctima.
- Webhook protegido mediante token.
- Bloqueo automático de IP tras alcanzar tres intentos fallidos de autenticación.
- Integración con el sistema de detección SIEM.
- Registro de acciones de bloqueo.
- Generación de eventos de respuesta en los logs.
- Protección de direcciones IP de infraestructura.
- Caducidad automática de bloqueos después de 15 minutos.
- Desbloqueo manual de direcciones IP desde el dashboard.
- Evaluación de decisiones SOAR basadas en anomalías detectadas por IA.
- Registro de decisiones, motivos, puntuaciones y resultados.
- Modo de simulación para evaluar respuestas de IA sin ejecutar bloqueos automáticos.

Las respuestas SOAR registran resultados diferenciados:

- `executed`: acción ejecutada.
- `simulated`: acción evaluada sin ejecutarse.
- `rejected`: acción rechazada por no cumplir los requisitos de evidencia.
- `skipped`: acción omitida por protección o por condiciones previas.
- `failed`: error durante la ejecución de la acción.

**Importante:** La respuesta tradicional basada en reglas está implementada. La respuesta basada en IA permanece en modo simulación y no debe considerarse un mecanismo de bloqueo autónomo validado.

### 🛡️ WAF y gestión de direcciones IP

- Identificación de solicitudes procedentes de IP bloqueadas.
- Intercepción de peticiones HTTP.
- Respuesta HTTP 403 para solicitudes bloqueadas.
- Registro de solicitudes rechazadas.
- Persistencia de direcciones IP bloqueadas mediante JSON.
- Recuperación de las IP bloqueadas al reiniciar el servicio.
- Caducidad automática de bloqueos después de 15 minutos.
- Protección de direcciones IP internas.
- Consulta de IP bloqueadas desde la API REST.
- Desbloqueo manual de direcciones IP desde el dashboard.
- Autenticación HTTP Basic para el desbloqueo manual desde la API.
- Consulta de IP bloqueadas sin autenticación para el dashboard.

### 📊 Dashboard de seguridad

Desarrollado con React y Vite.

Incluye:

- Visualización de estadísticas de seguridad mediante tarjetas.
- Indicador del estado de conexión con la API.
- Fecha y hora de la última actualización correcta.
- Gráficos de distribución de eventos por severidad, incluyendo eventos sin clasificar.
- Gráfico de actividad temporal agrupada por hora.
- Tabla de eventos de seguridad con fecha y hora completas.
- Diferenciación visual de los tipos de evento y sus niveles de severidad.
- Búsqueda por dirección IP.
- Búsqueda por usuario.
- Búsqueda por tipo de evento.
- Búsqueda por método de detección.
- Filtros por nivel de severidad.
- Filtros temporales y por rango de fechas.
- Contador de eventos filtrados respecto al total disponible.
- Visualización de alertas de IA.
- Visualización de las características analizadas por Isolation Forest.
- Visualización de la puntuación de anomalía.
- Diferenciación entre método HTTP y método de detección.
- Panel SOAR con estadísticas e historial de respuestas.
- Visualización de alertas de fuerza bruta por usuario.
- Diferenciación entre respuestas simuladas, rechazadas, ejecutadas y fallidas.
- Panel de administración WAF.
- Historial de solicitudes bloqueadas.
- Listado de direcciones IP actualmente bloqueadas.
- Desbloqueo manual de IP con autenticación administrativa.
- Actualización periódica de los datos.

## 🧪 Evaluación experimental de Machine Learning

Se ha desarrollado un procedimiento reproducible para comparar el modelo Isolation Forest actual con un modelo experimental.

La evaluación utiliza:

- 1.440 ventanas sintéticas.
- Ventanas temporales de 60 segundos.
- 360 ventanas normales.
- 1.080 ventanas sospechosas.
- Cuatro escenarios: normal, fuerza bruta, escaneo y errores de servidor.
- Separación de entrenamiento y evaluación por `session_id`.

### Resultados obtenidos

| Métrica | Modelo actual | Modelo experimental |
|---|---:|---:|
| Accuracy | 70,8 % | 69,4 % |
| Precision sospechosos | 70,8 % | 89,2 % |
| Recall sospechosos | 100 % | 64,7 % |
| F1 sospechosos | 82,9 % | 75,0 % |
| Falsos positivos | 126 | 24 |
| Falsos negativos | 0 | 108 |

### Conclusiones

El modelo actual clasifica todas las ventanas de evaluación como sospechosas, generando demasiados falsos positivos.

El modelo experimental reduce los falsos positivos y consigue una mayor precisión en la clasificación de eventos sospechosos, pero deja escapar una parte importante de ellos.

### Decisión técnica

- Mantener el modelo actual sin modificaciones.
- Conservar el modelo experimental como candidato.
- Mantener activas las reglas tradicionales del SIEM.
- Utilizar las detecciones ML como apoyo para generar alertas.
- No activar bloqueos automáticos basados exclusivamente en Machine Learning.

**Limitaciones:** La evaluación utiliza datos sintéticos y etiquetas definidas por escenario. Es una prueba experimental reproducible, no una validación independiente con tráfico real. Los resultados no deben extrapolarse a un entorno de producción.

Para consultar el procedimiento y los resultados completos, revisar `EVALUACION_ML.md`.

## 🧪 Pruebas realizadas

Se han realizado pruebas funcionales y experimentales para verificar el comportamiento de los diferentes componentes:

| Prueba | Resultado |
|---|---|
| Despliegue de servicios Docker | ✅ |
| Generación de eventos de seguridad | ✅ |
| Detección de tres fallos de login | ✅ |
| Correlación de fallos por usuario entre distintas IP | ✅ |
| Bloqueo automático mediante SOAR tradicional | ✅ |
| Rechazo de solicitudes mediante WAF | ✅ |
| Respuesta HTTP 403 para IP bloqueada | ✅ |
| Protección de IP de infraestructura | ✅ |
| Desbloqueo manual desde dashboard | ✅ |
| Persistencia del archivo de bloqueos y reinicio con estado vacío | ✅ |
| Recuperación de bloqueos WAF existentes tras reinicio | ⏳ Pendiente |
| Estado de conexión API y última actualización en dashboard | ✅ |
| Caducidad automática de bloqueos | ✅ |
| Entrenamiento y carga de Isolation Forest | ✅ |
| Análisis IA sobre tráfico del laboratorio | ✅ |
| Detección de anomalías en tráfico HTTP 404 de prueba | ✅ |
| Generación de eventos `ai_anomaly` y `soar_response` | ✅ |
| Evaluación de evidencias SOAR en modo simulación | ✅ |
| Exclusión de IP de infraestructura del análisis IA | ✅ |
| Historial ampliado de respuestas SOAR | ✅ |
| Visualización de métricas IA en el dashboard | ✅ |
| Búsqueda por IP, usuario y tipo de evento | ✅ |
| Filtrado por nivel de severidad | ✅ |
| Filtros temporales y por rango de fechas | ✅ |
| Evaluación ML con dataset sintético reproducible | ✅ |
| Validación de eventos malformados | ✅ |
| Manejo de líneas JSON inválidas sin detener el SIEM | ✅ |
| Conversión segura de códigos de estado HTTP | ✅ |
| Procesamiento de eventos válidos después de errores | ✅ |
| Rotación de logs probada en directorio temporal | ✅ |
| Paginación con total real y páginas sin duplicados | ✅ |
| Validación de parámetros de paginación | ✅ |
| Desbloqueo WAF sin credenciales: HTTP 401 | ✅ |
| Consulta de IP bloqueadas: HTTP 200 | ✅ |
| Importación del módulo SIEM sin iniciar el monitor | ✅ |
| Validación independiente con tráfico real | ⏳ Pendiente |

## 📂 Estructura del proyecto

```text
lab-blue-team/
│
├── app/
│   ├── data/
│   ├── logs/
│   ├── index.js
│   └── package.json
│
├── api/
│   ├── server.js
│   └── package.json
│
├── siem/
│   ├── detector.py
│   ├── evaluacion_ml_completa.py
│   ├── requirements.txt
│   ├── Dockerfile
│   └── models/
│
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   ├── App.jsx
│   │   └── App.css
│   └── package.json
│
├── docker-compose.yml
├── .env.example
├── .gitignore
├── EVALUACION_ML.md
└── README.md
```

Los archivos de logs, credenciales, modelos locales y datasets experimentales se excluyen del repositorio mediante `.gitignore`, según la configuración del proyecto.

## 🎯 Objetivos de aprendizaje

- Estructuración de logs de seguridad para ingesta en SIEM.
- Detección de amenazas mediante reglas de correlación.
- Correlación de eventos por IP y usuario.
- Aplicación de Machine Learning a la detección de anomalías.
- Automatización de defensa activa y contención de incidentes.
- Desarrollo de interfaces de monitorización con React.
- Integración de servicios mediante API REST.
- Administración de contenedores y redes Docker.
- Implementación de persistencia para mecanismos de seguridad.
- Diseño de un flujo básico de detección y respuesta ante incidentes.

## 🗺️ Roadmap del proyecto

### Infraestructura y detección

- [x] 🐳 Entorno Docker y red aislada.
- [x] 🖥️ Aplicación víctima y generación de logs.
- [x] 🔍 Detección SIEM basada en reglas.
- [x] 🧠 Integración inicial de Isolation Forest.
- [x] 🔌 API REST para consultar eventos.
- [x] 🚨 Visualización de alertas IA.
- [x] 🔗 Correlación de eventos por IP y usuario.
- [x] 🚫 Allowlist de infraestructura.
- [x] 🧹 Validación defensiva de eventos SIEM.
- [x] 🛡️ Gestión de líneas JSON corruptas sin detener el monitor.
- [x] 🔍 Conversión segura de códigos de estado HTTP.
- [x] ⚙️ Separación del arranque del SIEM respecto a la importación del módulo.
- [x] 🗂️ Script de rotación controlada de logs, con umbral y retención configurables.
- [x] 📄 Paginación de API con total real y validación de parámetros.

### Respuesta y protección

- [x] 🤖 Bloqueo automático de IP mediante SOAR tradicional.
- [x] 🛡️ Panel de administración WAF.
- [x] 🔓 Gestión y desbloqueo manual de IP.
- [x] 🔐 Autenticación administrativa para el desbloqueo manual WAF.
- [x] 💾 Persistencia de IP bloqueadas.
- [x] ⏱️ Caducidad automática de bloqueos.
- [x] 🚫 Protección de IP de infraestructura.
- [x] 🔗 Integración de anomalías IA con respuesta SOAR en modo simulación.
- [x] 📋 Ampliación del historial de respuestas SOAR.

### Dashboard y análisis

- [x] 📡 Monitorización y visualización de eventos SIEM.
- [x] 🤖 Panel SOAR con estadísticas e historial de respuestas.
- [x] 📊 Dashboard inicial en React.
- [x] 📡 Indicador de conexión con la API y última actualización.
- [x] 📊 Mejora visual de tarjetas estadísticas y gráficos de seguridad.
- [x] 📋 Mejoras en tabla de eventos, fechas, severidades y clasificación UNKNOWN.
- [x] 🔎 Búsqueda de eventos por IP, usuario y tipo.
- [x] 🎚️ Filtros por nivel de severidad.
- [x] 📅 Filtros temporales y por rango de fechas.
- [x] 📈 Visualización de métricas y puntuaciones de anomalías IA.
- [x] 🧪 Evaluación experimental comparativa de modelos ML.
- [ ] 📈 Validación y mejora del modelo de Machine Learning con tráfico real independiente.
- [ ] 🔬 Pruebas integrales automatizadas del flujo SIEM → SOAR → WAF.

---

## 👨‍💻 Autor

Proyecto personal de aprendizaje y experimentación en **ciberseguridad defensiva (Blue Team)**.

⭐ Si te resulta interesante, puedes explorar el repositorio, probar el laboratorio y seguir su evolución.