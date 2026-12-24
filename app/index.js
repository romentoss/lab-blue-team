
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

// Fechas de expiración de cada IP
const blockedIPsExpiry = new Map();

// IPs protegidas: nunca permitir su bloqueo
const IPS_PROTEGIDAS = new Set([
    '172.18.0.1', // Gateway Docker
    '172.18.0.3', // Victima
    '172.18.0.5', // SIEM
    '172.18.0.6'  // API
]);

// Caducidad automática de bloqueos: 15 minutos
const BLOCK_DURATION_MS = 15 * 60 * 1000;

// Guardar IP bloqueadas con fecha de expiración
function saveBlockedIPs() {
    const data = [...blockedIPs].map(ip => ({
        ip,
        expiresAt: blockedIPsExpiry.get(ip)
    }));

    fs.writeFileSync(
        BLOCKED_IPS_FILE,
        JSON.stringify(data, null, 2)
    );
}

// Revisar bloqueos caducados cada 10 segundos
setInterval(() => {
    const now = Date.now();
    let changed = false;

    for (const [ip, expiresAt] of blockedIPsExpiry.entries()) {
        if (now >= expiresAt) {
            blockedIPs.delete(ip);
            blockedIPsExpiry.delete(ip);
            console.log(`[WAF] Bloqueo caducado: ${ip}`);
            changed = true;
        }
    }

    if (changed) {
        saveBlockedIPs();
    }
}, 10000);



// Cargar bloqueos existentes
try {
    if (fs.existsSync(BLOCKED_IPS_FILE)) {
        const savedData = JSON.parse(
            fs.readFileSync(BLOCKED_IPS_FILE, 'utf8')
        );

        if (Array.isArray(savedData)) {
            savedData.forEach(item => {
                // Compatibilidad con el formato antiguo: ["IP"]
                const ip = typeof item === 'string' ? item : item.ip;

                const expiresAt = typeof item === 'string'
                    ? Date.now() + BLOCK_DURATION_MS
                    : item.expiresAt;

                if (
                    ip &&
                    net.isIP(ip) !== 0 &&
                    !IPS_PROTEGIDAS.has(ip) &&
                    Number.isFinite(expiresAt) &&
                    expiresAt > Date.now()
                ) {
                    blockedIPs.add(ip);
                    blockedIPsExpiry.set(ip, expiresAt);
                }
            });
        }
    }

    console.log(`[WAF] ${blockedIPs.size} IP bloqueadas recuperadas`);
    saveBlockedIPs();

} catch (error) {
    console.error('[WAF] Error cargando bloqueos:', error.message);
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

    if (IPS_PROTEGIDAS.has(ip)) {
        return res.status(403).json({
            message: 'No se permite bloquear una IP protegida'
        });
    }

    if (blockedIPs.has(ip)) {
        return res.status(200).json({
            message: 'La IP ya estaba bloqueada'
        });
    }

    blockedIPs.add(ip);

    // Registrar caducidad de 15 minutos
    blockedIPsExpiry.set(
        ip,
        Date.now() + BLOCK_DURATION_MS
    );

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
    blockedIPsExpiry.delete(ip);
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
