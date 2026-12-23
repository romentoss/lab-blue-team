
const express = require('express');
const cors = require('cors');
const fs = require('fs');
const net = require('net');
const app = express();
const PORT = 3001;

const LOG_FILE = '/logs/security.log';

const SOAR_TOKEN = process.env.SOAR_TOKEN;
const VICTIM_URL = 'http://victima:3000';

app.use(cors());
app.use(express.json());

// Comprobar estado de la API
app.get('/api/health', (req, res) => {
    res.json({
        status: 'healthy',
        service: 'blue-team-api',
        timestamp: new Date().toISOString()
    });
});




// Consultar las IP bloqueadas en el WAF
app.get('/api/waf/blocked-ips', async (req, res) => {
    try {
        if (!SOAR_TOKEN) {
            return res.status(503).json({
                error: 'SOAR no configurado'
            });
        }

        const response = await fetch(
            `${VICTIM_URL}/admin/blocked-ips`,
            {
                headers: {
                    'x-soar-token': SOAR_TOKEN
                }
            }
        );

        const data = await response.json();

        return res.status(response.status).json(data);

    } catch (error) {
        console.error('Error consultando IP bloqueadas:', error.message);

        return res.status(502).json({
            error: 'No se pudo conectar con el WAF'
        });
    }
});

// Desbloquear una IP desde el dashboard
app.post('/api/waf/unblock-ip', async (req, res) => {
    try {
        if (!SOAR_TOKEN) {
            return res.status(503).json({
                error: 'SOAR no configurado'
            });
        }

        const { ip } = req.body || {};

        if (!ip || net.isIP(ip) === 0) {
            return res.status(400).json({
                error: 'Dirección IP no válida'
            });
        }

        const response = await fetch(
            `${VICTIM_URL}/admin/unblock-ip`,
            {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'x-soar-token': SOAR_TOKEN
                },
                body: JSON.stringify({ ip })
            }
        );

        const data = await response.json();

        return res.status(response.status).json(data);

    } catch (error) {
        console.error('Error desbloqueando IP:', error.message);

        return res.status(502).json({
            error: 'No se pudo conectar con el WAF'
        });
    }
});


// Obtener eventos del SIEM
app.get('/api/events', (req, res) => {
    try {
        if (!fs.existsSync(LOG_FILE)) {
            return res.status(404).json({
                error: 'Archivo de logs no encontrado'
            });
        }

        const content = fs.readFileSync(LOG_FILE, 'utf8');

        const events = content
            .split('\n')
            .filter(line => line.trim())
            .slice(-100)
            .map(line => {
                try {
                    return JSON.parse(line);
                } catch {
                    return null;
                }
            })
            .filter(Boolean)
            .reverse();

        res.json({
            total: events.length,
            events
        });

    } catch (error) {
        console.error('Error leyendo logs:', error);

        res.status(500).json({
            error: 'Error interno consultando eventos'
        });
    }
});

// Iniciar servidor
app.listen(PORT, '0.0.0.0', () => {
    console.log(`BLUE TEAM API escuchando en puerto ${PORT}`);
});
