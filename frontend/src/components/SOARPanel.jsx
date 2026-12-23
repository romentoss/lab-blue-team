
function SOARPanel({ events = [] }) {
    // Obtener las acciones de bloqueo registradas por SOAR
    const blockedEvents = events.filter(
        event => event.event === 'ip_blocked'
    );

    // Calcular las IP únicas bloqueadas
    const blockedIPs = new Set(
        blockedEvents
            .map(event => event.source_ip)
            .filter(Boolean)
    );

    return (
        <section className="soar-panel">
            <div className="panel-heading">
                <h2>⚡ Centro de respuesta SOAR</h2>
                <span>Automatización de respuestas</span>
            </div>

            <div className="soar-stats">
                <article className="soar-stat-card">
                    <span>IPs bloqueadas</span>
                    <strong>{blockedIPs.size}</strong>
                </article>

                <article className="soar-stat-card">
                    <span>Acciones registradas</span>
                    <strong>{blockedEvents.length}</strong>
                </article>
            </div>

            <div className="panel-heading">
                <h2>Historial de respuestas</h2>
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

                                    <td>
                                        {event.source_ip || 'Desconocida'}
                                    </td>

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
                                    No hay respuestas SOAR registradas.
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
