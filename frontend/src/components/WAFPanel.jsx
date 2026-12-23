
import { useEffect, useState } from 'react';

function WAFPanel({ events = [] }) {
    const [blockedIPs, setBlockedIPs] = useState([]);
    const [loading, setLoading] = useState(true);
    const [unblockingIP, setUnblockingIP] = useState(null);
    const [error, setError] = useState('');
    const [message, setMessage] = useState('');

    // Consultar IP bloqueadas en la API
    const fetchBlockedIPs = async () => {
        try {
            const response = await fetch(
                'http://localhost:3001/api/waf/blocked-ips'
            );

            if (!response.ok) {
                throw new Error('No se pudo consultar el WAF');
            }

            const data = await response.json();

            const ips = Array.isArray(data.blocked_ips)
                ? data.blocked_ips
                : Object.keys(data.blocked_ips || {});

            setBlockedIPs(ips);
            setError('');
        } catch (err) {
            setError(err.message);
        } finally {
            setLoading(false);
        }
    };

    // Actualizar la lista cada 5 segundos
    useEffect(() => {
        fetchBlockedIPs();

        const interval = setInterval(fetchBlockedIPs, 5000);

        return () => clearInterval(interval);
    }, []);

    // Desbloquear una IP
    const handleUnblock = async (ip) => {
        const confirmed = window.confirm(
            `¿Seguro que quieres desbloquear la IP ${ip}?`
        );

        if (!confirmed) return;

        setUnblockingIP(ip);
        setError('');
        setMessage('');

        try {
            const response = await fetch(
                'http://localhost:3001/api/waf/unblock-ip',
                {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json'
                    },
                    body: JSON.stringify({ ip })
                }
            );

            const data = await response.json();

            if (!response.ok) {
                throw new Error(
                    data.error || 'No se pudo desbloquear la IP'
                );
            }

            setMessage(`La IP ${ip} ha sido desbloqueada.`);
            await fetchBlockedIPs();
        } catch (err) {
            setError(err.message);
        } finally {
            setUnblockingIP(null);
        }
    };

    // Historial de solicitudes rechazadas
    const blockedRequests = events.filter(
        event => event.event === 'blocked_request'
    );

    const uniqueBlockedIPs = new Set(
        blockedRequests
            .map(event => event.source_ip)
            .filter(Boolean)
    );

    const sortedRequests = [...blockedRequests].sort(
        (a, b) => new Date(b.timestamp) - new Date(a.timestamp)
    );

    return (
        <section className="waf-panel">
            <div className="panel-heading">
                <div>
                    <h2>🛡️ Firewall Web Application (WAF)</h2>
                    <span>Monitorización de solicitudes interceptadas</span>
                </div>

                <span className="waf-status">
                    <span className="online-dot"></span>
                    Protección activa
                </span>
            </div>

            <div className="waf-stats">
                <article className="waf-stat-card">
                    <span>Solicitudes bloqueadas</span>
                    <strong>{blockedRequests.length}</strong>
                    <small>Peticiones rechazadas por el WAF</small>
                </article>

                <article className="waf-stat-card">
                    <span>IP afectadas</span>
                    <strong>{uniqueBlockedIPs.size}</strong>
                    <small>Direcciones IP únicas del historial</small>
                </article>

                <article className="waf-stat-card">
                    <span>Último bloqueo</span>
                    <strong>
                        {sortedRequests.length > 0
                            ? new Date(
                                sortedRequests[0].timestamp
                            ).toLocaleTimeString()
                            : '—'}
                    </strong>
                    <small>Última petición rechazada</small>
                </article>
            </div>

            {/* Gestión de IP bloqueadas */}
            <div className="panel-heading">
                <div>
                    <h2>Gestión de IP bloqueadas</h2>
                    <span>Bloqueos activos en el firewall</span>
                </div>

                <span>{blockedIPs.length} IP bloqueadas</span>
            </div>

            {error && (
                <p className="waf-error">{error}</p>
            )}

            {message && (
                <p className="waf-success">{message}</p>
            )}

            <div className="table-wrapper">
                <table>
                    <thead>
                        <tr>
                            <th>Dirección IP</th>
                            <th>Estado</th>
                            <th>Acción</th>
                        </tr>
                    </thead>

                    <tbody>
                        {loading ? (
                            <tr>
                                <td colSpan="3">Consultando WAF...</td>
                            </tr>
                        ) : blockedIPs.length > 0 ? (
                            blockedIPs.map(ip => (
                                <tr key={ip}>
                                    <td>{ip}</td>
                                    <td>
                                        <span className="severity high">
                                            BLOQUEADA
                                        </span>
                                    </td>
                                    <td>
                                        <button
                                            className="waf-unblock-button"
                                            onClick={() => handleUnblock(ip)}
                                            disabled={unblockingIP !== null}
                                        >
                                            {unblockingIP === ip
                                                ? 'Desbloqueando...'
                                                : 'Desbloquear'}
                                        </button>
                                    </td>
                                </tr>
                            ))
                        ) : (
                            <tr>
                                <td colSpan="3">
                                    No hay IP bloqueadas actualmente.
                                </td>
                            </tr>
                        )}
                    </tbody>
                </table>
            </div>

            {/* Historial */}
            <div className="panel-heading">
                <h2>Historial de solicitudes bloqueadas</h2>
                <span>{blockedRequests.length} registros</span>
            </div>

            <div className="table-wrapper">
                <table>
                    <thead>
                        <tr>
                            <th>Fecha</th>
                            <th>IP de origen</th>
                            <th>Método</th>
                            <th>Endpoint</th>
                            <th>Motivo</th>
                            <th>Estado</th>
                        </tr>
                    </thead>

                    <tbody>
                        {sortedRequests.length > 0 ? (
                            sortedRequests.map((event, index) => (
                                <tr key={event.event_id || index}>
                                    <td>
                                        {event.timestamp
                                            ? new Date(event.timestamp).toLocaleString()
                                            : 'Sin fecha'}
                                    </td>
                                    <td>{event.source_ip || 'Desconocida'}</td>
                                    <td>{event.method || 'N/A'}</td>
                                    <td>{event.endpoint || 'N/A'}</td>
                                    <td>{event.reason || 'No especificado'}</td>
                                    <td>
                                        <span className="severity high">
                                            {event.status || 'BLOCKED'}
                                        </span>
                                    </td>
                                </tr>
                            ))
                        ) : (
                            <tr>
                                <td colSpan="6">
                                    No hay solicitudes bloqueadas registradas.
                                </td>
                            </tr>
                        )}
                    </tbody>
                </table>
            </div>
        </section>
    );
}

export default WAFPanel;
