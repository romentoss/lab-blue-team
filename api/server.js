
const express = require('express');
const cors = require('cors');
const fs = require('fs');

const app = express();
const PORT = 3001;

const LOG_FILE = '/logs/security.log';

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
