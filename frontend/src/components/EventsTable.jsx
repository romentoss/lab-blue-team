function EventsTable({ events = [] }) {
    return (
        <section className="panel" id="events">
            <div className="panel-heading">
                <h2>Últimos eventos de seguridad</h2>
                <span>Registro de actividad</span>
            </div>

            <div className="table-wrapper">
                <table>
                    <thead>
                        <tr>
                            <th>Hora</th>
                            <th>IP origen</th>
                            <th>Evento</th>
                            <th>Clasificación</th>
                        </tr>
                    </thead>

                    <tbody>
                        {events.length > 0 ? (
                            events.map((event, index) => {
                                const severity =
                                    event.severity ||
                                    event.event_severity ||
                                    'INFO';

                                const eventName =
                                    event.event ||
                                    event.event_type ||
                                    'Evento de seguridad';

                                const time = event.timestamp
                                    ? new Date(event.timestamp).toLocaleTimeString()
                                    : '--:--:--';

                                return (
                                    <tr key={event.event_id || index}>
                                        <td>{time}</td>
                                        <td>{event.source_ip || 'Desconocida'}</td>
                                        <td>{eventName}</td>
                                        <td>
                                            <span className={`severity ${severity.toLowerCase()}`}>
                                                {severity}
                                            </span>
                                        </td>
                                    </tr>
                                );
                            })
                        ) : (
                            <tr>
                                <td colSpan="4">No hay eventos disponibles.</td>
                            </tr>
                        )}
                    </tbody>
                </table>
            </div>
        </section>
    );
}

export default EventsTable;