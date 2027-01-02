
const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const net = require('net');

const app = express();

const PORT = Number(process.env.PORT) || 3000;
const LOG_DIR = path.join(__dirname, 'logs');
const LOG_FILE = path.join(LOG_DIR, 'security.log');

const DATA_DIR = path.join(__dirname, 'data');
const BLOCKED_IPS_FILE = path.join(DATA_DIR, 'blocked-ips.json');

const SOAR_TOKEN = process.env.SOAR_TOKEN || '';
const ADMIN_USERNAME = process.env.ADMIN_USERNAME || '';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';

const BLOCK_DURATION_MS = 15 * 60 * 1000;

const IPS_PROTEGIDAS = new Set(
    (process.env.PROTECTED_IPS || '172.18.0.1,172.18.0.3,172.18.0.5,172.18.0.6')
        .split(',')
        .map(ip => normalizeIP(ip.trim()))
        .filter(ip => net.isIP(ip) !== 0)
);

fs.mkdirSync(LOG_DIR, { recursive: true });
fs.mkdirSync(DATA_DIR, { recursive: true });

const logStream = fs.createWriteStream(LOG_FILE, {
    flags: 'a'
});

logStream.on('error', error => {
    console.error('[LOG] Error escribiendo logs:', error.message);
});

app.disable('x-powered-by');
app.use(express.json({ limit: '10kb' }));

// --------------------------------------------------
// UTILIDADES
// --------------------------------------------------

function normalizeIP(ip) {
    if (typeof ip !== 'string') return 'unknown';

    const normalized = ip.trim().replace(/^::ffff:/i, '');

    return net.isIP(normalized) ? normalized : 'unknown';
}

function isValidIP(ip) {
    return typeof ip === 'string' && net.isIP(ip) !== 0;
}

function safeCompare(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string') {
        return false;
    }

    const bufferA = Buffer.from(a);
    const bufferB = Buffer.from(b);

    if (bufferA.length !== bufferB.length) {
        return false;
    }

    return crypto.timingSafeEqual(bufferA, bufferB);
}

function getSeverity(statusCode) {
    if (statusCode >= 500) return 'high';
    if (statusCode >= 400) return 'medium';
    return 'low';
}

function logSecurityEvent(eventData) {
    if (!logStream.writable) {
        console.error('[LOG] Stream no disponible');
        return;
    }

    const event = {
        timestamp: new Date().toISOString(),
        event_id: crypto.randomUUID(),
        ...eventData
    };

    logStream.write(JSON.stringify(event) + '\n');
}

// --------------------------------------------------
// ESTADO DEL WAF
// --------------------------------------------------

const blockedIPs = new Set();
const blockedIPsExpiry = new Map();

function saveBlockedIPs() {
    const data = [...blockedIPs].map(ip => ({
        ip,
        expiresAt: blockedIPsExpiry.get(ip)
    }));

    const temporaryFile = `${BLOCKED_IPS_FILE}.tmp`;

    fs.writeFileSync(
        temporaryFile,
        JSON.stringify(data, null, 2),
        { encoding: 'utf8', mode: 0o600 }
    );

    fs.renameSync(temporaryFile, BLOCKED_IPS_FILE);
}

function loadBlockedIPs() {
    if (!fs.existsSync(BLOCKED_IPS_FILE)) {
        saveBlockedIPs();
        return;
    }

    try {
        const savedData = JSON.parse(
            fs.readFileSync(BLOCKED_IPS_FILE, 'utf8')
        );

        if (!Array.isArray(savedData)) {
            throw new Error('Formato de bloqueos no válido');
        }

        const now = Date.now();

        for (const item of savedData) {
            const ip = normalizeIP(
                typeof item === 'string' ? item : item.ip
            );

            const expiresAt = typeof item === 'string'
                ? now + BLOCK_DURATION_MS
                : item.expiresAt;

            if (
                ip !== 'unknown' &&
                !IPS_PROTEGIDAS.has(ip) &&
                Number.isFinite(expiresAt) &&
                expiresAt > now
            ) {
                blockedIPs.add(ip);
                blockedIPsExpiry.set(ip, expiresAt);
            }
        }

        saveBlockedIPs();

        console.log(
            `[WAF] ${blockedIPs.size} bloqueos recuperados`
        );
    } catch (error) {
        console.error(
            '[WAF] Error recuperando bloqueos:',
            error.message
        );

        throw error;
    }
}

function removeExpiredBlocks() {
    const now = Date.now();
    let changed = false;

    for (const [ip, expiresAt] of blockedIPsExpiry.entries()) {
        if (now >= expiresAt) {
            blockedIPs.delete(ip);
            blockedIPsExpiry.delete(ip);

            logSecurityEvent({
                event: 'ip_unblocked',
                source_ip: ip,
                username: 'WAF',
                status: 'EXPIRED',
                reason: 'BLOCK_EXPIRED',
                event_severity: 'low'
            });

            console.log(`[WAF] Bloqueo caducado: ${ip}`);
            changed = true;
        }
    }

    if (changed) {
        try {
            saveBlockedIPs();
        } catch (error) {
            console.error(
                '[WAF] Error guardando expiraciones:',
                error.message
            );
        }
    }
}

loadBlockedIPs();

const expirationInterval = setInterval(
    removeExpiredBlocks,
    10000
);

// --------------------------------------------------
// AUTENTICACIÓN INTERNA SOAR
// --------------------------------------------------

function authenticateSOAR(req, res, next) {
    if (!SOAR_TOKEN) {
        return res.status(503).json({
            message: 'SOAR no configurado'
        });
    }

    const token = req.get('x-soar-token');

    if (!safeCompare(token, SOAR_TOKEN)) {
        return res.status(401).json({
            message: 'No autorizado'
        });
    }

    next();
}

// --------------------------------------------------
// TELEMETRÍA HTTP
// --------------------------------------------------

app.use((req, res, next) => {
    const startTime = process.hrtime.bigint();

    req.sourceIP = normalizeIP(req.ip);
    req.auditUsername = 'N/A';

    res.on('finish', () => {
        // No generar telemetría para consultas automáticas
        // de monitorización.
        const ignoredEndpoints = [
            '/health',
            '/admin/blocked-ips'
        ];

        if (
            req.method === 'GET' &&
            ['/health', '/admin/blocked-ips'].includes(req.path)
        ) {
            return;
        }

        const elapsed = Number(
            process.hrtime.bigint() - startTime
        ) / 1e6;

        logSecurityEvent({
            event: 'http_request',
            source_ip: req.sourceIP,
            username: req.auditUsername,
            method: req.method,
            endpoint: req.path,
            status_code: res.statusCode,
            response_time_ms: Number(elapsed.toFixed(2)),
            user_agent: req.get('user-agent') || 'unknown',
            event_severity: getSeverity(res.statusCode)
        });
    });

    next();
});

// --------------------------------------------------
// MIDDLEWARE WAF
// --------------------------------------------------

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

// --------------------------------------------------
// ADMINISTRACIÓN SOAR
// --------------------------------------------------

app.post(
    '/admin/block-ip',
    authenticateSOAR,
    (req, res) => {
        const { ip } = req.body || {};

        if (!isValidIP(ip)) {
            return res.status(400).json({
                message: 'Dirección IP no válida'
            });
        }

        const normalizedIP = normalizeIP(ip);

        if (IPS_PROTEGIDAS.has(normalizedIP)) {
            return res.status(403).json({
                message: 'No se permite bloquear una IP protegida'
            });
        }

        if (blockedIPs.has(normalizedIP)) {
            return res.status(200).json({
                message: 'La IP ya estaba bloqueada'
            });
        }

        const expiresAt = Date.now() + BLOCK_DURATION_MS;

        blockedIPs.add(normalizedIP);
        blockedIPsExpiry.set(normalizedIP, expiresAt);

        try {
            saveBlockedIPs();
        } catch (error) {
            blockedIPs.delete(normalizedIP);
            blockedIPsExpiry.delete(normalizedIP);

            console.error('[WAF] Error persistiendo bloqueo:', error);

            return res.status(500).json({
                message: 'No se pudo guardar el bloqueo'
            });
        }

        logSecurityEvent({
            event: 'ip_blocked',
            source_ip: normalizedIP,
            username: 'SOAR',
            status: 'BLOCKED',
            expires_at: new Date(expiresAt).toISOString(),
            event_severity: 'high'
        });

        console.log(`[WAF] IP bloqueada: ${normalizedIP}`);

        return res.status(200).json({
            message: `IP ${normalizedIP} bloqueada`,
            expires_at: new Date(expiresAt).toISOString()
        });
    }
);

app.get(
    '/admin/blocked-ips',
    authenticateSOAR,
    (req, res) => {
        return res.status(200).json({
            total: blockedIPs.size,
            blocked_ips: Array.from(blockedIPs).map(ip => ({
                ip,
                expires_at: new Date(
                    blockedIPsExpiry.get(ip)
                ).toISOString()
            }))
        });
    }
);

app.post(
    '/admin/unblock-ip',
    authenticateSOAR,
    (req, res) => {
        const { ip } = req.body || {};

        if (!isValidIP(ip)) {
            return res.status(400).json({
                message: 'Dirección IP no válida'
            });
        }

        const normalizedIP = normalizeIP(ip);

        if (!blockedIPs.has(normalizedIP)) {
            return res.status(404).json({
                message: 'La IP no estaba bloqueada'
            });
        }

        blockedIPs.delete(normalizedIP);
        blockedIPsExpiry.delete(normalizedIP);

        try {
            saveBlockedIPs();
        } catch (error) {
            blockedIPs.add(normalizedIP);
            blockedIPsExpiry.set(
                normalizedIP,
                Date.now() + BLOCK_DURATION_MS
            );

            console.error('[WAF] Error guardando desbloqueo:', error);

            return res.status(500).json({
                message: 'No se pudo guardar el desbloqueo'
            });
        }

        logSecurityEvent({
            event: 'ip_unblocked',
            source_ip: normalizedIP,
            username: 'SOAR',
            status: 'UNBLOCKED',
            event_severity: 'medium'
        });

        console.log(`[WAF] IP desbloqueada: ${normalizedIP}`);

        return res.status(200).json({
            message: `IP ${normalizedIP} desbloqueada correctamente`
        });
    }
);

// --------------------------------------------------
// LOGIN
// --------------------------------------------------

app.post('/login', (req, res) => {
    const { username, password } = req.body || {};
    const ip = req.sourceIP;

    req.auditUsername =
        typeof username === 'string'
            ? username.slice(0, 100)
            : 'unknown';

    if (!ADMIN_USERNAME || !ADMIN_PASSWORD) {
        return res.status(503).json({
            message: 'Autenticación no configurada'
        });
    }

    const validUsername = safeCompare(
        username,
        ADMIN_USERNAME
    );

    const validPassword = safeCompare(
        password,
        ADMIN_PASSWORD
    );

    if (validUsername && validPassword) {
        logSecurityEvent({
            event: 'login_attempt',
            source_ip: ip,
            username: req.auditUsername,
            status: 'SUCCESS',
            method: req.method,
            endpoint: req.path,
            status_code: 200,
            event_severity: 'low'
        });

        return res.status(200).json({
            message: 'Bienvenido administrador'
        });
    }

    logSecurityEvent({
        event: 'login_attempt',
        source_ip: ip,
        username: req.auditUsername,
        status: 'FAILED',
        method: req.method,
        endpoint: req.path,
        status_code: 401,
        event_severity: 'medium'
    });

    return res.status(401).json({
        message: 'Credenciales incorrectas'
    });
});

// --------------------------------------------------
// HEALTHCHECK
// --------------------------------------------------

app.get('/health', (req, res) => {
    const healthy =
        logStream.writable &&
        !logStream.destroyed;

    return res.status(healthy ? 200 : 503).json({
        status: healthy ? 'healthy' : 'unhealthy',
        service: 'victima',
        telemetry: healthy ? 'active' : 'inactive',
        waf: 'active'
    });
});

// --------------------------------------------------
// INICIO Y CIERRE
// --------------------------------------------------

const server = app.listen(PORT, '0.0.0.0', () => {
    console.log('Blue Team Victim iniciado');
    console.log(`Puerto: ${PORT}`);
    console.log('WAF: activo');
    console.log('Telemetría: activa');
    console.log(`Logs: ${LOG_FILE}`);

    if (!SOAR_TOKEN) {
        console.error('[CONFIG] SOAR_TOKEN no configurado');
    }

    if (!ADMIN_USERNAME || !ADMIN_PASSWORD) {
        console.error('[CONFIG] Credenciales de administrador no configuradas');
    }
});

let shuttingDown = false;

function shutdown() {
    if (shuttingDown) return;

    shuttingDown = true;

    console.log('[SYSTEM] Cerrando aplicación...');

    clearInterval(expirationInterval);

    server.close(() => {
        logStream.end(() => {
            process.exit(0);
        });
    });

    setTimeout(() => {
        console.error('[SYSTEM] Cierre forzado');
        process.exit(1);
    }, 10000).unref();
}

process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
