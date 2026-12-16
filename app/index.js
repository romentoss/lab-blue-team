const express = require('express');
const fs = require('fs');
const path = require('path');

const app = express();
app.use(express.json());

// Función clave de Blue Team: registrar eventos en formato JSON
function logSecurityEvent(event, ip, user, status) {
    const logEntry = JSON.stringify({
        timestamp: new Date().toISOString(),
        event: event,
        source_ip: ip,
        username: user,
        status: status
    }) + '\n';

    fs.appendFileSync(path.join(__dirname, 'logs', 'security.log'), logEntry);
}

app.post('/login', (req, res) => {
    const { username, password } = req.body;
    // Obtenemos la IP del atacante (limpiando el prefijo IPv6 si existe)
    const ip = req.ip.replace('::ffff:', '');

    if (username === 'admin' && password === 'SuperSegura123!') {
        logSecurityEvent('login_attempt', ip, username, 'SUCCESS');
        return res.status(200).json({ message: 'Bienvenido admin' });
    }

    // Si falla, registramos el fallo (vital para detectar fuerza bruta)
    logSecurityEvent('login_attempt', ip, username, 'FAILED');
    return res.status(401).json({ message: 'Credenciales incorrectas' });
});

app.listen(3000, () => {
    console.log('Víctima escuchando en el puerto 3000');
});
