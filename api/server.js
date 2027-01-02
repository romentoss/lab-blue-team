
const express = require('express');
const cors = require('cors');
const fs = require('fs');
const readline = require('readline');
const net = require('net');
const crypto = require('crypto');

const app = express();

const PORT = Number(process.env.PORT) || 3001;
const LOG_FILE = process.env.LOG_FILE || '/logs/security.log';

const SOAR_TOKEN = process.env.SOAR_TOKEN || '';
const ADMIN_USERNAME = process.env.ADMIN_USERNAME || '';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const VICTIM_URL = process.env.VICTIM_URL || 'http://victima:3000';

const CORS_ORIGIN = process.env.CORS_ORIGIN || 'http://localhost:5173';

const DEFAULT_LIMIT = 100;
const MAX_LIMIT = 500;
const FETCH_TIMEOUT = 3000;

app.use(cors({
  origin: CORS_ORIGIN
}));

app.use(express.json({ limit: '10kb' }));

// Comunicación segura con el WAF.
async function wafRequest(endpoint, options = {}) {
  if (!SOAR_TOKEN) {
    throw new Error('SOAR no configurado');
  }

  return fetch(`${VICTIM_URL}${endpoint}`, {
    ...options,
    signal: AbortSignal.timeout(FETCH_TIMEOUT),
    headers: {
      ...options.headers,
      'x-soar-token': SOAR_TOKEN
    }
  });
}

// Autenticación administrativa para operaciones sensibles.
function safeCredentialCompare(received, expected) {
  const a = Buffer.from(received, 'utf8');
  const b = Buffer.from(expected, 'utf8');

  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function authenticateAdmin(req, res, next) {
  if (!ADMIN_USERNAME || !ADMIN_PASSWORD) {
    return res.status(503).json({
      error: 'Autenticación administrativa no configurada'
    });
  }

  const authorization = req.get('authorization') || '';
  const match = authorization.match(/^Basic\s+(.+)$/i);

  if (!match) {
    return res.status(401).json({
      error: 'Autenticación administrativa requerida'
    });
  }

  let credentials;

  try {
    credentials = Buffer.from(match[1], 'base64').toString('utf8');
  } catch {
    return res.status(401).json({ error: 'Credenciales no válidas' });
  }

  const separator = credentials.indexOf(':');

  if (separator < 0) {
    return res.status(401).json({ error: 'Credenciales no válidas' });
  }

  const username = credentials.slice(0, separator);
  const password = credentials.slice(separator + 1);

  if (
    !safeCredentialCompare(username, ADMIN_USERNAME) ||
    !safeCredentialCompare(password, ADMIN_PASSWORD)
  ) {
    return res.status(401).json({ error: 'Credenciales no válidas' });
  }

  next();
}

// Leer solamente los últimos eventos del archivo.
async function readLastEvents(limit, offset = 0) {
  if (!fs.existsSync(LOG_FILE)) {
    throw new Error('Archivo de logs no encontrado');
  }

  const events = [];
  let total = 0;
  const maxStored = limit + offset;

  const fileStream = fs.createReadStream(LOG_FILE, {
    encoding: 'utf8'
  });

  const lineReader = readline.createInterface({
    input: fileStream,
    crlfDelay: Infinity
  });

  try {
    for await (const line of lineReader) {
      if (!line.trim()) continue;

      try {
        const event = JSON.parse(line);
        total++;
        events.push(event);

        // Conservar solo los eventos necesarios para esta página.
        if (events.length > maxStored) {
          events.shift();
        }
      } catch {
        // Ignorar líneas JSON incompletas o inválidas.
      }
    }
  } finally {
    lineReader.close();
    fileStream.destroy();
  }

  // Los eventos más recientes primero.
  return {
    events: events.reverse().slice(offset, offset + limit),
    total
  };
}

// Estado de la API y disponibilidad del WAF.
app.get('/api/health', async (req, res) => {
  let wafStatus = 'healthy';

  try {
    const response = await wafRequest('/admin/blocked-ips');

    if (!response.ok) {
      wafStatus = 'unhealthy';
    } else {
      await response.body?.cancel();
    }
  } catch {
    wafStatus = 'unhealthy';
  }

  const healthy = wafStatus === 'healthy';

  return res.status(healthy ? 200 : 503).json({
    status: healthy ? 'healthy' : 'degraded',
    service: 'blue-team-api',
    components: {
      api: 'healthy',
      waf: wafStatus
    },
    timestamp: new Date().toISOString()
  });
});

// Consultar IP bloqueadas.
app.get('/api/waf/blocked-ips', async (req, res) => {
  try {
    const response = await wafRequest('/admin/blocked-ips');

    const data = await response.json();

    return res.status(response.status).json(data);

  } catch (error) {
    console.error('Error consultando IP bloqueadas:', error.message);

    return res.status(502).json({
      error: 'No se pudo conectar con el WAF'
    });
  }
});

// Desbloquear IP.
app.post('/api/waf/unblock-ip', authenticateAdmin, async (req, res) => {
  try {
    const { ip } = req.body || {};

    if (!ip || net.isIP(ip) === 0) {
      return res.status(400).json({
        error: 'Dirección IP no válida'
      });
    }

    const response = await wafRequest('/admin/unblock-ip', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ ip })
    });

    const data = await response.json();

    return res.status(response.status).json(data);

  } catch (error) {
    console.error('Error desbloqueando IP:', error.message);

    return res.status(502).json({
      error: 'No se pudo conectar con el WAF'
    });
  }
});

// Consultar eventos con paginación.
app.get('/api/events', async (req, res) => {
  try {
    const rawLimit = req.query.limit;
    const rawOffset = req.query.offset;

    const limit = rawLimit === undefined
      ? DEFAULT_LIMIT
      : (typeof rawLimit === 'string' && rawLimit.trim() !== ''
        ? Number(rawLimit)
        : NaN);

    const offset = rawOffset === undefined
      ? 0
      : (typeof rawOffset === 'string' && rawOffset.trim() !== ''
        ? Number(rawOffset)
        : NaN);

    if (
      !Number.isInteger(limit) ||
      limit < 1 ||
      limit > MAX_LIMIT ||
      !Number.isInteger(offset) ||
      offset < 0
    ) {
      return res.status(400).json({
        error: 'Parámetros de paginación no válidos',
        maxLimit: MAX_LIMIT
      });
    }

    const result = await readLastEvents(limit, offset);

    return res.json({
      total: result.total,
      limit,
      offset,
      events: result.events
    });

  } catch (error) {
    console.error('Error leyendo logs:', error.message);

    return res.status(500).json({
      error: 'Error interno consultando eventos'
    });
  }
});

// Iniciar servidor únicamente cuando se ejecuta directamente.
if (require.main === module) {
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`BLUE TEAM API escuchando en puerto ${PORT}`);
  });
}

// Exportar la aplicación para las pruebas automatizadas.
module.exports = app;