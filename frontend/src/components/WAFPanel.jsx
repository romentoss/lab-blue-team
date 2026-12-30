import PropTypes from 'prop-types';

import { useCallback, useEffect, useState } from 'react';

const API_URL = import.meta.env.VITE_API_URL || 'http://localhost:3001';

function WAFPanel({ events = [] }) {
    const [blockedIPs, setBlockedIPs] = useState([]);
    const [loading, setLoading] = useState(true);
    const [unblockingIP, setUnblockingIP] = useState(null);
    const [error, setError] = useState('');
    const [message, setMessage] = useState('');
    const [wafStatus, setWafStatus] = useState('checking');

    const fetchBlockedIPs = useCallback(async (signal) => {
        try {
            const response = await fetch(
                `${API_URL}/api/waf/blocked-ips`,
                { signal }
            );

            if (!response.ok) {
                throw new Error('No se pudo consultar el WAF');
            }

            const data = await response.json();

            const ips = Array.isArray(data.blocked_ips)
                ? data.blocked_ips
                : Object.keys(data.blocked_ips || {});

            setBlockedIPs(ips);
            setWafStatus('online');
            setError('');
        } catch (err) {
            if (err.name === 'AbortError') return;

            setWafStatus('offline');
            setError(err.message || 'Error de conexión con el WAF');
        } finally {
            setLoading(false);
        }
    }, []);

    useEffect(() => {
        let active = true;
        let controller;
        let timeout;

        const refresh = async () => {
            controller = new AbortController();

            try {
                await fetchBlockedIPs(controller.signal);
            } finally {
                if (active) {
                    timeout = setTimeout(refresh, 5000);
                }
            }
        };

        refresh();

        return () => {
            active = false;
            clearTimeout(timeout);
            controller?.abort();
        };
    }, [fetchBlockedIPs]);

    const handleUnblock = async (ip) => {
        const confirmed = window.confirm(
            `¿Seguro que quieres desbloquear la IP ${ip}?`
        );

        if (!confirmed) return;

        const username = window.prompt('Usuario administrador:');
        if (username === null) return;

        const password = window.prompt('Contraseña administrativa:');
        if (password === null) return;

        if (!username || !password) {
            setError('Debes introducir usuario y contraseña.');
            return;
        }

        const authorization = `Basic ${btoa(`${username}:${password}`)}`;

        setUnblockingIP(ip);
        setError('');
        setMessage('');

        try {
            const response = await fetch(
                `${API_URL}/api/waf/unblock-ip`,
                {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'Authorization': authorization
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
            setError(err.message || 'Error al desbloquear la IP');
        } finally {
            setUnblockingIP(null);
        }
    };

    const blockedRequests = events.filter(
        event => event.event === 'blocked_request'
    );

    const uniqueBlockedIPs = new Set(
        blockedRequests
            .map(event => event.source_ip)
            .filter(Boolean)
    );

    const sortedRequests = [...blockedRequests].sort(
        (a, b) =>
            new Date(b.timestamp).getTime() -
            new Date(a.timestamp).getTime()
    );

    const statusLabels = {
        checking: 'Comprobando WAF',
        online: 'WAF conectado',
        offline: 'WAF desconectado'
    };

    return (
        <section className="waf-panel">
            <div className="panel-heading">
                <div>
                    <h2>🛡️ Firewall Web Application (WAF)</h2>
                    <span>Monitorización de solicitudes interceptadas</span>
                </div>

                <span className="waf-status">
                    <span
                        className={`online-dot ${wafStatus === 'offline' ? 'offline-dot' : ''
                            }`}
                    />
                    {statusLabels[wafStatus]}
                </span>
            </div>

            <div className="waf-stats">
                <article className="waf-stat-card">
                    <span>Solicitudes bloqueadas</span>
                    <strong>{blockedRequests.length}</strong>
                    <small>Peticiones rechazadas en los eventos cargados</small>
                </article>

                <article className="waf-stat-card">
                    <span>IP afectadas</span>
                    <strong>{uniqueBlockedIPs.size}</strong>
                    <small>Direcciones únicas del historial cargado</small>
                </article>

                <article className="waf-stat-card">
                    <span>Bloqueos activos</span>
                    <strong>{blockedIPs.length}</strong>
                    <small>Direcciones actualmente bloqueadas</small>
                </article>
            </div>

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
                                            disabled={
                                                unblockingIP !== null ||
                                                wafStatus !== 'online'
                                            }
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
                                    {wafStatus === 'offline'
                                        ? 'No se pudo consultar el WAF.'
                                        : 'No hay IP bloqueadas actualmente.'}
                                </td>
                            </tr>
                        )}
                    </tbody>
                </table>
            </div>

            <div className="panel-heading">
                <h2>Historial de solicitudes bloqueadas</h2>
                <span>{blockedRequests.length} registros cargados</span>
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
                                            ? new Date(event.timestamp).toLocaleString('es-ES')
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

WAFPanel.propTypes = { events: PropTypes.arrayOf(PropTypes.object) };

export default WAFPanel;
