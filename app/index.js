
const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const net = require('net');

const app = express();

const PORT = 3000;
const LOG_DIR = path.join(__dirname, 'logs');
const LOG_FILE = path.join(LOG_DIR, 'security.log');

const SOAR_TOKEN = process.env.SOAR_TOKEN;

// Inicializar directorio de logs
fs.mkdirSync(LOG_DIR, { recursive: true });

// Stream de escritura asíncrona
const logStream = fs.createWriteStream(LOG_FILE, {
    flags: 'a'
});

app.use(express.json({ limit: '10kb' }));

// WAF: lista de IP bloqueadas

// Archivo persistente de IP bloqueadas
const DATA_DIR = path.join(__dirname, 'data');
const BLOCKED_IPS_FILE = path.join(DATA_DIR, 'blocked-ips.json');

// Crear carpeta si no existe
if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
}

// Cargar IP bloqueadas al iniciar
let blockedIPs = new Set();

try {
    if (fs.existsSync(BLOCKED_IPS_FILE)) {
        const savedIPs = JSON.parse(
            fs.readFileSync(BLOCKED_IPS_FILE, 'utf8')
        );

        blockedIPs = new Set(savedIPs);
        console.log(`[WAF] ${blockedIPs.size} IP bloqueadas recuperadas`);
    }
} catch (error) {
    console.error('[WAF] Error cargando IP bloqueadas:', error.message);
}

// Guardar IP bloqueadas
function saveBlockedIPs() {
    fs.writeFileSync(
        BLOCKED_IPS_FILE,
        JSON.stringify([...blockedIPs], null, 2)
    );
}

// Normalizar IP
function normalizeIP(ip) {
    if (!ip) return 'unknown';

    return ip.replace(/^::ffff:/, '');
}

// Clasificación básica de severidad
function getSeverity(statusCode) {
    if (statusCode >= 500) return 'high';
    if (statusCode >= 400) return 'medium';
    return 'low';
}

// Logger centralizado
function logSecurityEvent(eventData) {
    const event = {
        timestamp: new Date().toISOString(),
        event_id: crypto.randomUUID(),
        ...eventData
    };

    logStream.write(JSON.stringify(event) + '\n');
}

// Middleware de telemetría HTTP
app.use((req, res, next) => {
    const startTime = process.hrtime.bigint();

    req.eventId = crypto.randomUUID();
    req.sourceIP = normalizeIP(req.ip);
    req.auditUsername = 'N/A';

    res.on('finish', () => {
        const elapsed = process.hrtime.bigint() - startTime;
        const responseTime = Number(elapsed) / 1e6;

        logSecurityEvent({
            event: 'http_request',
            source_ip: req.sourceIP,
            username: req.auditUsername,
            method: req.method,
            endpoint: req.path,
            status_code: res.statusCode,
            response_time_ms: Number(responseTime.toFixed(2)),
            user_agent: req.get('user-agent') || 'unknown',
            event_severity: getSeverity(res.statusCode)
        });
    });

    next();
});


// Middleware WAF
app.use((req, res, next) => {
    const ip = req.sourceIP;

    if (blockedIPs.has(ip)) {
        logSecurityEvent({
            event: 'blocked_request',
            source_ip: ip,
            username: 'N/A',
            method: req.method,
            endpoint: req.path,
            user_agent: req.get('user-agent') || 'unknown',
            status_code: 403,
            status: 'BLOCKED',
            reason: 'IP_BLOCKED',
            event_severity: 'high'
        });

        return res.status(403).json({
            message: 'Acceso denegado: IP bloqueada por seguridad'
        });
    }

    next();
});

// Endpoint administrativo SOAR
app.post('/admin/block-ip', (req, res) => {

    if (!SOAR_TOKEN) {
        return res.status(503).json({
            message: 'SOAR no configurado'
        });
    }

    const token = req.get('x-soar-token');

    if (!token || token !== SOAR_TOKEN) {
        return res.status(401).json({
            message: 'No autorizado'
        });
    }

    const { ip } = req.body;

    if (!ip || net.isIP(ip) === 0) {
        return res.status(400).json({
            message: 'Dirección IP no válida'
        });
    }

    if (blockedIPs.has(ip)) {
        return res.status(200).json({
            message: 'La IP ya estaba bloqueada'
        });
    }

    blockedIPs.add(ip);
    saveBlockedIPs();

    logSecurityEvent({
        event: 'ip_blocked',
        source_ip: ip,
        username: 'SOAR',
        status: 'BLOCKED',
        event_severity: 'high'
    });

    console.log(`[WAF] IP bloqueada por SOAR: ${ip}`);

    return res.status(200).json({
        message: `IP ${ip} bloqueada`
    });
});


// Consultar IP actualmente bloqueadas
app.get('/admin/blocked-ips', (req, res) => {
    if (!SOAR_TOKEN) {
        return res.status(503).json({
            message: 'SOAR no configurado'
        });
    }

    const token = req.get('x-soar-token');

    if (!token || token !== SOAR_TOKEN) {
        return res.status(401).json({
            message: 'No autorizado'
        });
    }

    return res.status(200).json({
        total: blockedIPs.size,
        blocked_ips: Array.from(blockedIPs)
    });
});

// Endpoint administrativo SOAR para desbloquear una IP
app.post('/admin/unblock-ip', (req, res) => {
    if (!SOAR_TOKEN) {
        return res.status(503).json({
            message: 'SOAR no configurado'
        });
    }

    const token = req.get('x-soar-token');

    if (!token || token !== SOAR_TOKEN) {
        return res.status(401).json({
            message: 'No autorizado'
        });
    }

    const { ip } = req.body || {};

    if (!ip || net.isIP(ip) === 0) {
        return res.status(400).json({
            message: 'Dirección IP no válida'
        });
    }

    if (!blockedIPs.has(ip)) {
        return res.status(404).json({
            message: 'La IP no estaba bloqueada'
        });
    }

    blockedIPs.delete(ip);
    saveBlockedIPs();

    logSecurityEvent({
        event: 'ip_unblocked',
        source_ip: ip,
        username: 'SOAR',
        status: 'UNBLOCKED',
        event_severity: 'medium'
    });

    console.log(`[WAF] IP desbloqueada por SOAR: ${ip}`);

    return res.status(200).json({
        message: `IP ${ip} desbloqueada correctamente`
    });
});
// Login
app.post('/login', (req, res) => {
    const { username, password } = req.body || {};
    const ip = req.sourceIP;

    req.auditUsername =
        typeof username === 'string'
            ? username.slice(0, 100)
            : 'unknown';

    if (
        username === 'admin' &&
        password === 'SuperSegura123!'
    ) {
        logSecurityEvent({
            event: 'login_attempt',
            source_ip: ip,
            username: req.auditUsername,
            status: 'SUCCESS',
            event_severity: 'low'
        });

        return res.status(200).json({
            message: 'Bienvenido admin'
        });
    }

    logSecurityEvent({
        event: 'login_attempt',
        source_ip: ip,
        username: req.auditUsername,
        status: 'FAILED',
        event_severity: 'medium'
    });

    return res.status(401).json({
        message: 'Credenciales incorrectas'
    });
});

// Healthcheck
app.get('/health', (req, res) => {
    res.json({
        status: 'healthy',
        service: 'victima',
        telemetry: 'active'
    });
});

// Inicio
const server = app.listen(PORT, '0.0.0.0', () => {
    console.log('Blue Team Victim iniciado');
    console.log(`Puerto: ${PORT}`);
    console.log('WAF: activo');
    console.log('Telemetry: activa');
    console.log(`Logs: ${LOG_FILE}`);
});

// Cierre ordenado
function shutdown() {
    server.close(() => {
        logStream.end(() => {
            process.exit(0);
        });
    });
}

process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
