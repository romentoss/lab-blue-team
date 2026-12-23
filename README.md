# 🛡️ Blue Team & SOAR Lab en Docker

Laboratorio de ciberseguridad defensiva (Blue Team) diseñado para practicar la detección de amenazas, el análisis de telemetría y la respuesta automatizada a incidentes (SOAR), utilizando **Docker, Node.js, Python y React**.

El proyecto simula un pequeño entorno SOC (*Security Operations Center*) que permite generar actividad sospechosa, analizar eventos de seguridad, detectar anomalías mediante Machine Learning y visualizar alertas desde un dashboard.

## 🏗️ Arquitectura del Laboratorio

El entorno despliega una red aislada en Docker con los siguientes servicios:

1. **🖥️ Víctima (`Node.js` / Express):** Aplicación web que genera registros de auditoría estructurados en formato `JSON` (`security.log`).
2. **⚔️ Atacante (`Alpine Linux`):** Contenedor aislado utilizado para simular actividad maliciosa, como ataques de fuerza bruta (*Brute Force*).
3. **🔍 Motor SIEM (`Python`):** Monitoriza los logs en tiempo real y aplica reglas de detección y correlación para identificar patrones sospechosos.
4. **🧠 Motor de IA (`Scikit-learn`):** Utiliza el algoritmo **Isolation Forest** para detectar anomalías basadas en el comportamiento de las solicitudes.
5. **🤖 Respuesta SOAR (`Python` + `Node.js`):** Automatiza acciones de respuesta, incluyendo el bloqueo de IP tras superar determinados umbrales de detección.
6. **🛡️ WAF (`Node.js` / Express):** Intercepta solicitudes procedentes de direcciones IP bloqueadas.
7. **🔌 API REST (`Node.js` / Express):** Expone los eventos de seguridad para su consulta desde el dashboard.
8. **📊 Dashboard (`React` / `Vite`):** Interfaz visual para consultar estadísticas, eventos y alertas de seguridad.

## ⚙️ Tecnologías utilizadas

- 🐳 Docker y Docker Compose
- 🟢 Node.js y Express
- 🐍 Python 3.11
- 🧠 Scikit-learn e Isolation Forest
- 📈 NumPy y Pandas
- ⚛️ React y Vite
- 🔌 API REST
- 📄 Logs estructurados en JSON

## 🚀 Cómo levantar el entorno

### 1. Clonar el repositorio

```bash
git clone https://github.com/romentoss/lab-blue-team.git
cd lab-blue-team
```

### 2. Configurar las variables de entorno

Crear un archivo `.env` en la raíz del proyecto:

```env
SOAR_TOKEN=CAMBIAR_POR_UN_TOKEN_SEGURO
```

⚠️ **Importante:** No subir nunca el archivo `.env` a GitHub.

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

🩺 Estado de la API:

`http://localhost:3001/api/health`

📋 Eventos de seguridad:

`http://localhost:3001/api/events`

### 7. Iniciar el dashboard React

Desde la carpeta `frontend`:

```bash
npm install
npm run dev
```

🌐 Abrir en el navegador:

`http://localhost:5173`

## 🔍 Funcionalidades implementadas

### 📡 Monitorización y registro de eventos

- Registro de solicitudes HTTP.
- Registro de intentos de autenticación.
- Identificación de IP de origen.
- Registro de códigos de respuesta HTTP.
- Generación de logs estructurados en JSON.

### 🔎 Detección SIEM

- Monitorización de logs en tiempo real.
- Detección de múltiples intentos de autenticación fallidos.
- Análisis de eventos mediante ventanas temporales.
- Generación de alertas de seguridad.

### 🧠 Detección de anomalías mediante IA

Implementación de un modelo **Isolation Forest** para identificar comportamientos diferentes al tráfico habitual.

Características analizadas:

- Número total de eventos.
- Intentos de autenticación fallidos.
- Respuestas HTTP 4xx.
- Respuestas HTTP 5xx.
- Número de endpoints diferentes.

### 🤖 Respuesta automatizada SOAR

- Comunicación entre el SIEM y la aplicación víctima.
- Bloqueo de IP mediante webhook protegido por token.
- Registro de acciones de bloqueo.
- Generación de eventos de respuesta en los logs.

ℹ️ Actualmente, el bloqueo automático está asociado a reglas de detección de autenticación. La respuesta automática ante anomalías detectadas por IA está pendiente de integración.

### 🛡️ WAF

- Identificación de solicitudes procedentes de IP bloqueadas.
- Intercepción de peticiones.
- Registro de solicitudes bloqueadas.

### 📊 Dashboard de seguridad

- Visualización de estadísticas de seguridad.
- Tabla de eventos.
- Gráficos de actividad.
- Visualización de alertas de IA.
- Actualización periódica de los datos.

## 📂 Estructura del proyecto

```text
lab-blue-team/
│
├── app/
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
└── .gitignore
```

## 🎯 Objetivos de aprendizaje

- Estructuración de logs de seguridad para ingesta en SIEM.
- Detección de amenazas mediante reglas de correlación.
- Aplicación de Machine Learning a la detección de anomalías.
- Automatización de defensa activa y contención de incidentes.
- Desarrollo de interfaces de monitorización con React.
- Integración de servicios mediante API REST.
- Administración de contenedores y redes Docker.

## 🗺️ Roadmap del proyecto

- [x] 🐳 Entorno Docker y red aislada.
- [x] 🖥️ Aplicación víctima y generación de logs.
- [x] 🔍 Detección SIEM basada en reglas.
- [x] 🤖 Bloqueo de IP mediante SOAR.
- [x] 🧠 Integración inicial de Isolation Forest.
- [x] 🔌 API REST para consultar eventos.
- [x] 📊 Dashboard inicial en React.
- [x] 🚨 Visualización de alertas IA.
- [ ] 📡 Panel independiente de monitorización SIEM.
- [ ] 🤖 Panel de gestión SOAR.
- [ ] 🛡️ Panel de administración WAF.
- [ ] 🔎 Filtros avanzados de eventos.
- [ ] 🔗 Integración de anomalías IA con respuesta SOAR.
- [ ] 💾 Persistencia de IP bloqueadas.

---

## 👨‍💻 Autor

Proyecto personal de aprendizaje y experimentación en **ciberseguridad defensiva (Blue Team)**.

⭐ Si te resulta interesante, puedes explorar el repositorio, probar el laboratorio y seguir su evolución.