
import { useEffect, useState } from 'react';

function SOARPanel({ events = [] }) {
    const [activeBlockedIPs, setActiveBlockedIPs] = useState([]);
    const [loadingIPs, setLoadingIPs] = useState(true);
    const [error, setError] = useState('');

    // Historial tradicional de bloqueos
    const blockedEvents = events.filter(
        event => event.event === 'ip_blocked'
    );

    // Historial ampliado de decisiones SOAR IA
    const soarEvents = events
        .filter(event => event.event === 'soar_response')
        .sort(
            (a, b) =>
                new Date(b.timestamp) - new Date(a.timestamp)
        );

    const userBruteforceEvents = events
        .filter(event => event.event === 'user_bruteforce_alert')
        .sort(
            (a, b) =>
                new Date(b.timestamp) - new Date(a.timestamp)
        );

    const blockedIPs = new Set(
        blockedEvents
            .map(event => event.source_ip)
            .filter(Boolean)
    );

    const uniqueSoarIPs = new Set(
        soarEvents
            .map(event => event.source_ip)
            .filter(Boolean)
    );

    useEffect(() => {
        const loadBlockedIPs = async () => {
            try {
                const response = await fetch(
                    'http://localhost:3001/api/waf/blocked-ips'
                );

                if (!response.ok) {
                    throw new Error('No se pudo consultar el estado del WAF');
                }

                const data = await response.json();

                const ips = Array.isArray(data.blocked_ips)
                    ? data.blocked_ips
                    : Object.keys(data.blocked_ips || {});

                setActiveBlockedIPs(ips);
                setError('');
            } catch (err) {
                setError(err.message);
            } finally {
                setLoadingIPs(false);
            }
        };

        loadBlockedIPs();

        const interval = setInterval(loadBlockedIPs, 5000);

        return () => clearInterval(interval);
    }, []);

    const getResultClass = (result) => {
        switch (result) {
            case 'executed':
                return 'high';
            case 'failed':
                return 'high';
            case 'simulated':
                return 'medium';
            case 'rejected':
            case 'skipped':
                return 'low';
            default:
                return 'low';
        }
    };

    return (
        <section className="soar-panel">
            <div className="panel-heading">
                <h2>Centro de respuesta SOAR</h2>
                <span>Automatización de respuestas</span>
            </div>

            <div className="soar-stats">
                <article className="soar-stat-card">
                    <span>IPs actualmente bloqueadas</span>
                    <strong>{activeBlockedIPs.length}</strong>
                </article>

                <article className="soar-stat-card">
                    <span>IPs únicas del historial</span>
                    <strong>{blockedIPs.size}</strong>
                </article>

                <article className="soar-stat-card">
                    <span>Bloqueos tradicionales</span>
                    <strong>{blockedEvents.length}</strong>
                </article>

                <article className="soar-stat-card">
                    <span>Decisiones SOAR IA</span>
                    <strong>{soarEvents.length}</strong>
                </article>
            </div>

            <div className="panel-heading">
                <h2>Estado actual del WAF</h2>
                <span>Actualización cada 5 segundos</span>
            </div>

            {loadingIPs && <p>Consultando IP bloqueadas...</p>}

            {error && (
                <p className="error-message">{error}</p>
            )}

            {!loadingIPs && !error && (
                <div className="table-wrapper">
                    <table>
                        <thead>
                            <tr>
                                <th>IP bloqueada</th>
                                <th>Estado</th>
                            </tr>
                        </thead>

                        <tbody>
                            {activeBlockedIPs.length > 0 ? (
                                activeBlockedIPs.map(ip => (
                                    <tr key={ip}>
                                        <td>{ip}</td>
                                        <td>
                                            <span className="severity high">
                                                BLOQUEADA
                                            </span>
                                        </td>
                                    </tr>
                                ))
                            ) : (
                                <tr>
                                    <td colSpan="2">
                                        No hay IP bloqueadas actualmente.
                                    </td>
                                </tr>
                            )}
                        </tbody>
                    </table>
                </div>
            )}

            <div className="panel-heading">
                <h2>Historial de bloqueos tradicionales</h2>
                <span>{blockedEvents.length} registros</span>
            </div>

            <div className="table-wrapper">
                <table>
                    <thead>
                        <tr>
                            <th>Fecha</th>
                            <th>IP afectada</th>
                            <th>Acción</th>
                            <th>Estado</th>
                        </tr>
                    </thead>

                    <tbody>
                        {blockedEvents.length > 0 ? (
                            blockedEvents.map((event, index) => (
                                <tr key={event.event_id || index}>
                                    <td>
                                        {event.timestamp
                                            ? new Date(event.timestamp).toLocaleString()
                                            : 'Sin fecha'}
                                    </td>
                                    <td>{event.source_ip || 'Desconocida'}</td>
                                    <td>Bloqueo automático</td>
                                    <td>
                                        <span className="severity high">
                                            {event.status || 'BLOCKED'}
                                        </span>
                                    </td>
                                </tr>
                            ))
                        ) : (
                            <tr>
                                <td colSpan="4">
                                    No hay bloqueos tradicionales registrados.
                                </td>
                            </tr>
                        )}
                    </tbody>
                </table>
            </div>

            <div className="panel-heading">
                <h2>Historial ampliado de decisiones SOAR IA</h2>
                <span>{soarEvents.length} decisiones</span>
            </div>

            <div className="soar-stats">
                <article className="soar-stat-card">
                    <span>Simuladas</span>
                    <strong>
                        {soarEvents.filter(e => e.result === 'simulated').length}
                    </strong>
                </article>

                <article className="soar-stat-card">
                    <span>Rechazadas</span>
                    <strong>
                        {soarEvents.filter(e => e.result === 'rejected').length}
                    </strong>
                </article>

                <article className="soar-stat-card">
                    <span>Ejecutadas</span>
                    <strong>
                        {soarEvents.filter(e => e.result === 'executed').length}
                    </strong>
                </article>

                <article className="soar-stat-card">
                    <span>Fallidas</span>
                    <strong>
                        {soarEvents.filter(e => e.result === 'failed').length}
                    </strong>
                </article>
            </div>

            <div className="table-wrapper">
                <table>
                    <thead>
                        <tr>
                            <th>Fecha</th>
                            <th>IP afectada</th>
                            <th>Acción</th>
                            <th>Resultado</th>
                            <th>Motivo</th>
                            <th>Puntuación IA</th>
                        </tr>
                    </thead>

                    <tbody>
                        {soarEvents.length > 0 ? (
                            soarEvents.map((event, index) => (
                                <tr key={event.event_id || index}>
                                    <td>
                                        {event.timestamp
                                            ? new Date(event.timestamp).toLocaleString()
                                            : 'Sin fecha'}
                                    </td>

                                    <td>{event.source_ip || 'Desconocida'}</td>

                                    <td>{event.action || 'Sin acción'}</td>

                                    <td>
                                        <span className={`severity ${getResultClass(event.result)}`}>
                                            {(event.result || 'unknown').toUpperCase()}
                                        </span>
                                    </td>

                                    <td>{event.reason || 'Sin motivo'}</td>

                                    <td>
                                        {typeof event.score === 'number'
                                            ? event.score.toFixed(4)
                                            : 'N/A'}
                                    </td>
                                </tr>
                            ))
                        ) : (
                            <tr>
                                <td colSpan="6">
                                    No hay decisiones SOAR IA registradas.
                                </td>
                            </tr>
                        )}
                    </tbody>
                </table>
            </div>
            <div className="panel-heading">
                <h2>Alertas de fuerza bruta por usuario</h2>
                <span>{userBruteforceEvents.length} alertas</span>
            </div>

            <div className="soar-stats">
                <article className="soar-stat-card">
                    <span>Alertas detectadas</span>
                    <strong>{userBruteforceEvents.length}</strong>
                </article>

                <article className="soar-stat-card">
                    <span>Usuarios afectados</span>
                    <strong>
                        {new Set(
                            userBruteforceEvents.map(event => event.username)
                        ).size}
                    </strong>
                </article>
            </div>

            <div className="table-wrapper">
                <table>
                    <thead>
                        <tr>
                            <th>Fecha</th>
                            <th>Usuario</th>
                            <th>IP origen</th>
                            <th>Intentos fallidos</th>
                            <th>Ventana</th>
                            <th>Método</th>
                            <th>Severidad</th>
                        </tr>
                    </thead>

                    <tbody>
                        {userBruteforceEvents.length > 0 ? (
                            userBruteforceEvents.map((event, index) => (
                                <tr key={event.event_id || index}>
                                    <td>
                                        {event.timestamp
                                            ? new Date(event.timestamp).toLocaleString()
                                            : 'Sin fecha'}
                                    </td>

                                    <td>{event.username || 'Desconocido'}</td>

                                    <td>{event.source_ip || 'Desconocida'}</td>

                                    <td>{event.failed_attempts ?? 'N/A'}</td>

                                    <td>
                                        {event.window_seconds
                                            ? `${event.window_seconds} segundos`
                                            : 'N/A'}
                                    </td>

                                    <td>{event.detection_method || 'N/A'}</td>

                                    <td>
                                        <span className="severity high">
                                            {(event.event_severity || 'HIGH').toUpperCase()}
                                        </span>
                                    </td>
                                </tr>
                            ))
                        ) : (
                            <tr>
                                <td colSpan="7">
                                    No hay alertas de fuerza bruta por usuario.
                                </td>
                            </tr>
                        )}
                    </tbody>
                </table>
            </div>
        </section>
    );
}

export default SOARPanel;
