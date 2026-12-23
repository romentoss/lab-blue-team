
import { useState } from 'react';

function EventsTable({ events = [] }) {
    const [severityFilter, setSeverityFilter] = useState('ALL');
    const [search, setSearch] = useState('');

    const filteredEvents = events.filter(event => {
        const severity = (
            event.event_severity ||
            event.severity ||
            'INFO'
        ).toUpperCase();

        const eventName = (
            event.event ||
            event.event_type ||
            'Evento de seguridad'
        ).toLowerCase();

        const ip = (event.source_ip || '').toLowerCase();

        const matchesSeverity =
            severityFilter === 'ALL' ||
            severity === severityFilter;

        const matchesSearch =
            eventName.includes(search.toLowerCase()) ||
            ip.includes(search.toLowerCase());

        return matchesSeverity && matchesSearch;
    });

    return (
        <section className="panel" id="events">
            <div className="panel-heading">
                <h2>Monitorización de eventos SIEM</h2>
                <span>{filteredEvents.length} eventos visibles</span>
            </div>

            <div className="events-filters">
                <input
                    type="text"
                    placeholder="Buscar por IP o tipo de evento..."
                    value={search}
                    onChange={e => setSearch(e.target.value)}
                />

                <select
                    value={severityFilter}
                    onChange={e => setSeverityFilter(e.target.value)}
                >
                    <option value="ALL">Todas las severidades</option>
                    <option value="INFO">Informativo</option>
                    <option value="LOW">Baja</option>
                    <option value="MEDIUM">Media</option>
                    <option value="HIGH">Alta</option>
                    <option value="CRITICAL">Crítica</option>
                </select>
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
                        {filteredEvents.length > 0 ? (
                            filteredEvents.map((event, index) => {
                                const severity = (
                                    event.event_severity ||
                                    event.severity ||
                                    'INFO'
                                ).toUpperCase();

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
                                <td colSpan="4">
                                    No se encontraron eventos.
                                </td>
                            </tr>
                        )}
                    </tbody>
                </table>
            </div>
        </section>
    );
}

export default EventsTable;
