
import { useState } from 'react';

function EventsTable({ events = [] }) {
    const [severityFilter, setSeverityFilter] = useState('ALL');
    const [search, setSearch] = useState('');
    const [dateFrom, setDateFrom] = useState('');
    const [dateTo, setDateTo] = useState('');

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
        const username = (event.username || '').toLowerCase();
        const method = (event.detection_method || '').toLowerCase();

        const searchTerm = search.toLowerCase();

        const matchesSeverity =
            severityFilter === 'ALL' ||
            severity === severityFilter;

        const matchesSearch =
            eventName.includes(searchTerm) ||
            ip.includes(searchTerm) ||
            username.includes(searchTerm) ||
            method.includes(searchTerm);

        const eventDate = new Date(event.timestamp);
        const validDate = !Number.isNaN(eventDate.getTime());

        const localDate = validDate
            ? [
                eventDate.getFullYear(),
                String(eventDate.getMonth() + 1).padStart(2, '0'),
                String(eventDate.getDate()).padStart(2, '0')
            ].join('-')
            : '';

        const matchesDateFrom =
            !dateFrom || (validDate && localDate >= dateFrom);

        const matchesDateTo =
            !dateTo || (validDate && localDate <= dateTo);

        return (
            matchesSeverity &&
            matchesSearch &&
            matchesDateFrom &&
            matchesDateTo
        );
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
                    placeholder="Buscar por IP, usuario, evento o método..."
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

                <label>
                    Desde:
                    <input
                        type="date"
                        value={dateFrom}
                        onChange={e => setDateFrom(e.target.value)}
                    />
                </label>

                <label>
                    Hasta:
                    <input
                        type="date"
                        value={dateTo}
                        min={dateFrom || undefined}
                        onChange={e => setDateTo(e.target.value)}
                    />
                </label>

                <button
                    type="button"
                    onClick={() => {
                        setSearch('');
                        setSeverityFilter('ALL');
                        setDateFrom('');
                        setDateTo('');
                    }}
                >
                    Limpiar filtros
                </button>
            </div>

            <div className="table-wrapper">
                <table>
                    <thead>
                        <tr>
                            <th>Hora</th>
                            <th>IP origen</th>
                            <th>Usuario</th>
                            <th>Evento</th>
                            <th>Intentos</th>
                            <th>Método</th>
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
                                        <td>{event.username || 'N/A'}</td>
                                        <td>{eventName}</td>
                                        <td>
                                            {event.failed_attempts ?? 'N/A'}
                                        </td>
                                        <td>
                                            {event.detection_method || 'N/A'}
                                        </td>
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
                                <td colSpan="7">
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
