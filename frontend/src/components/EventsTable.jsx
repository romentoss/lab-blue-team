import PropTypes from 'prop-types';

import { useState } from 'react';

function EventsTable({ events = [] }) {
    const [severityFilter, setSeverityFilter] = useState('ALL');
    const [search, setSearch] = useState('');
    const [dateFrom, setDateFrom] = useState('');
    const [dateTo, setDateTo] = useState('');
    const [showTelemetry, setShowTelemetry] = useState(false);

    const getEventData = (event) => {
        const features = event.features || {};
        const details = event.details || {};

        const username =
            event.username ||
            details.username ||
            'N/A';

        const endpoint =
            event.endpoint ||
            details.endpoint ||
            'N/A';

        const failedAttempts =
            event.failed_attempts ??
            features.failed_logins ??
            details.failed_attempts ??
            'N/A';

        const totalEvents =
            event.total_events ??
            features.total_events ??
            'N/A';

        const http4xx =
            event.http_4xx ??
            features.http_4xx ??
            'N/A';

        const http5xx =
            event.http_5xx ??
            features.http_5xx ??
            'N/A';

        const httpMethod =
            event.method ||
            details.method ||
            'N/A';

        const detectionMethod =
            event.detection_method ||
            'N/A';

        const score =
            event.score ?? 'N/A';

        const severity = (
            event.event_severity ||
            event.severity ||
            'UNKNOWN'
        ).toUpperCase();

        return {
            username,
            endpoint,
            failedAttempts,
            totalEvents,
            http4xx,
            http5xx,
            httpMethod,
            detectionMethod,
            score,
            severity,
            features
        };
    };

    const filteredEvents = events.filter(event => {
        const eventName = (
            event.event || event.event_type || ''
        ).toLowerCase();

        if (eventName === 'http_request' && !showTelemetry) {
            return false;
        }

        const data = getEventData(event);

        const matchesSeverity =
            severityFilter === 'ALL' ||
            data.severity === severityFilter;

        const searchTerm = search.toLowerCase();

        const searchableValues = [
            eventName,
            event.source_ip,
            data.username,
            data.endpoint,
            data.failedAttempts,
            data.totalEvents,
            data.http4xx,
            data.http5xx,
            data.httpMethod,
            data.detectionMethod,
            data.severity,
            data.score,
            event.action,
            event.result,
            event.reason,
            JSON.stringify(data.features)
        ];

        const matchesSearch = searchableValues.some(value =>
            String(value ?? '').toLowerCase().includes(searchTerm)
        );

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
                <span>
                    {filteredEvents.length} de {events.length} eventos
                    {showTelemetry ? ' · Telemetría incluida' : ' · Sin telemetría HTTP'}
                </span>
            </div>

            <div className="events-filters">
                <input
                    type="text"
                    placeholder="Buscar por IP, usuario, evento, endpoint..."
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
                    <option value="UNKNOWN">Sin clasificar</option>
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
                        min={dateFrom || undefined}
                        value={dateTo}
                        onChange={e => setDateTo(e.target.value)}
                    />
                </label>

                <label>
                    <input
                        type="checkbox"
                        checked={showTelemetry}
                        onChange={e => setShowTelemetry(e.target.checked)}
                    />
                    Mostrar telemetría HTTP
                </label>

                <button
                    type="button"
                    onClick={() => {
                        setSearch('');
                        setSeverityFilter('ALL');
                        setDateFrom('');
                        setDateTo('');
                        setShowTelemetry(false);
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
                            <th>Endpoint</th>
                            <th>Fallos login</th>
                            <th>Total eventos</th>
                            <th>HTTP 4xx</th>
                            <th>HTTP 5xx</th>
                            <th>Método HTTP</th>
                            <th>Detección</th>
                            <th>Score IA</th>
                            <th>Clasificación</th>
                        </tr>
                    </thead>

                    <tbody>
                        {filteredEvents.length > 0 ? (
                            filteredEvents.map((event, index) => {
                                const data = getEventData(event);

                                const eventName =
                                    event.event ||
                                    event.event_type ||
                                    'Evento de seguridad';

                                const eventDate = new Date(event.timestamp);

                                const time = !Number.isNaN(eventDate.getTime())
                                    ? eventDate.toLocaleString('es-ES', {
                                        day: '2-digit',
                                        month: '2-digit',
                                        year: 'numeric',
                                        hour: '2-digit',
                                        minute: '2-digit',
                                        second: '2-digit'
                                    })
                                    : 'Fecha desconocida';

                                return (
                                    <tr key={event.event_id || `${event.timestamp}-${event.source_ip}-${index}`}>
                                        <td>{time}</td>
                                        <td>{event.source_ip || 'Desconocida'}</td>
                                        <td>{data.username}</td>
                                        <td>
                                            <span className={`event-type event-type-${eventName.toLowerCase()}`}>
                                                {eventName.replaceAll('_', ' ')}
                                            </span>
                                        </td>
                                        <td>{data.endpoint}</td>
                                        <td>{data.failedAttempts}</td>
                                        <td>{data.totalEvents}</td>
                                        <td>{data.http4xx}</td>
                                        <td>{data.http5xx}</td>
                                        <td>{data.httpMethod}</td>
                                        <td>{data.detectionMethod}</td>
                                        <td>{data.score}</td>
                                        <td>
                                            <span className={`severity ${data.severity.toLowerCase()}`}>
                                                {data.severity}
                                            </span>
                                        </td>
                                    </tr>
                                );
                            })
                        ) : (
                            <tr>
                                <td colSpan="13">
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

EventsTable.propTypes = { events: PropTypes.arrayOf(PropTypes.object) };

export default EventsTable;
