
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'blue-team-test-'));
const logFile = path.join(tempDir, 'security.log');

const sampleEvents = [
    { timestamp: '2027-01-01T10:00:00Z', type: 'login', severity: 'LOW' },
    { timestamp: '2027-01-01T10:01:00Z', type: 'scan', severity: 'MEDIUM' },
    { timestamp: '2027-01-01T10:02:00Z', type: 'attack', severity: 'HIGH' },
    { timestamp: '2027-01-01T10:03:00Z', type: 'blocked', severity: 'HIGH' }
];

fs.writeFileSync(
    logFile,
    sampleEvents.map(event => JSON.stringify(event)).join('\n') + '\n'
);

process.env.LOG_FILE = logFile;
process.env.ADMIN_USERNAME = 'test-admin';
process.env.ADMIN_PASSWORD = 'test-password';

const app = require('../server');

let server;
let baseUrl;

test.before(async () => {
    server = http.createServer(app);

    await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', resolve);
    });

    const address = server.address();
    baseUrl = `http://127.0.0.1:${address.port}`;
});

test.after(async () => {
    if (server) {
        await new Promise(resolve => server.close(resolve));
    }

    fs.rmSync(tempDir, { recursive: true, force: true });
});

test('GET /api/events devuelve eventos y total correctos', async () => {
    const response = await fetch(`${baseUrl}/api/events?limit=2&offset=0`);
    const data = await response.json();

    assert.equal(response.status, 200);
    assert.equal(data.total, 4);
    assert.equal(data.limit, 2);
    assert.equal(data.offset, 0);
    assert.equal(data.events.length, 2);
});

test('GET /api/events respeta el offset', async () => {
    const response = await fetch(`${baseUrl}/api/events?limit=2&offset=2`);
    const data = await response.json();

    assert.equal(response.status, 200);
    assert.equal(data.total, 4);
    assert.equal(data.events.length, 2);
    assert.equal(data.events[0].type, 'scan');
});

test('GET /api/events rechaza parámetros inválidos', async () => {
    const invalidQueries = [
        'limit=0',
        'limit=501',
        'limit=1.5',
        'limit=abc',
        'offset=-1',
        'limit='
    ];

    for (const query of invalidQueries) {
        const response = await fetch(`${baseUrl}/api/events?${query}`);
        const data = await response.json();

        assert.equal(response.status, 400, `Falló la validación: ${query}`);
        assert.equal(data.error, 'Parámetros de paginación no válidos');
    }
});

test('GET /api/health devuelve estado saludable', async () => {
    const response = await fetch(`${baseUrl}/api/health`);
    const data = await response.json();

    assert.equal(response.status, 200);
    assert.equal(data.status, 'healthy');
    assert.equal(data.service, 'blue-team-api');
    assert.ok(data.timestamp);
});

test('POST /api/waf/unblock-ip rechaza peticiones sin autenticación', async () => {
    const response = await fetch(`${baseUrl}/api/waf/unblock-ip`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json'
        },
        body: JSON.stringify({
            ip: '203.0.113.123'
        })
    });

    const data = await response.json();

    assert.equal(response.status, 401);
    assert.equal(
        data.error,
        'Autenticación administrativa requerida'
    );
});

test('POST /api/waf/unblock-ip rechaza credenciales incorrectas', async () => {
    const invalidCredentials = Buffer
        .from('usuario-incorrecto:clave-incorrecta')
        .toString('base64');

    const response = await fetch(`${baseUrl}/api/waf/unblock-ip`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'Authorization': `Basic ${invalidCredentials}`
        },
        body: JSON.stringify({
            ip: '203.0.113.123'
        })
    });

    const data = await response.json();

    assert.equal(response.status, 401);
    assert.equal(data.error, 'Credenciales no válidas');
});

test('POST /api/waf/unblock-ip acepta autenticación válida antes de validar la IP', async () => {
    const validCredentials = Buffer
        .from('test-admin:test-password')
        .toString('base64');

    const response = await fetch(`${baseUrl}/api/waf/unblock-ip`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'Authorization': `Basic ${validCredentials}`
        },
        body: JSON.stringify({
            ip: 'direccion-invalida'
        })
    });

    const data = await response.json();

    assert.equal(response.status, 400);
    assert.equal(data.error, 'Dirección IP no válida');
});

test('GET /api/events ignora líneas JSON inválidas', async () => {
    fs.appendFileSync(logFile, 'ESTO_NO_ES_JSON\n');

    const response = await fetch(`${baseUrl}/api/events?limit=10`);
    const data = await response.json();

    assert.equal(response.status, 200);
    assert.equal(data.total, 4);
    assert.equal(data.events.length, 4);
});