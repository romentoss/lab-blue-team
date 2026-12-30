import PropTypes from 'prop-types';

function AIAlerts({ events = [] }) {
    const alerts = events.filter(
        (event) => event.event === 'ai_anomaly'
    );

    return (
        <section className="ai-alerts">
            <div className="ai-alerts-header">
                <h2>Alertas de Inteligencia Artificial</h2>
                <span className="ai-alert-count">
                    {alerts.length} alertas
                </span>
            </div>

            {alerts.length === 0 ? (
                <p className="ai-empty">
                    No hay anomalías detectadas por IA.
                </p>
            ) : (
                <div className="ai-alert-list">
                    {alerts.map((alert) => (
                        <article
                            className="ai-alert-card"
                            key={alert.event_id}
                        >
                            <div>
                                <strong>IP de origen</strong>
                                <p>{alert.source_ip}</p>
                            </div>

                            <div>
                                <strong>Puntuación</strong>
                                <p>{Number(alert.score).toFixed(4)}</p>
                            </div>

                            <div>
                                <strong>Severidad</strong>
                                <p className="ai-severity">
                                    {alert.event_severity?.toUpperCase()}
                                </p>
                            </div>
                            <div>
                                <strong>Nivel de evidencia</strong>
                                <p>
                                    {alert.evidence_level === 'thresholds_met'
                                        ? 'Umbrales cumplidos'
                                        : alert.evidence_level === 'preliminary'
                                            ? 'Preliminar'
                                            : 'Sin clasificar'}
                                </p>
                            </div>

                            <div>
                                <strong>Fecha</strong>
                                <p>
                                    {new Date(alert.timestamp).toLocaleString()}
                                </p>
                            </div>
                        </article>
                    ))}
                </div>
            )}
        </section>
    );
}

AIAlerts.propTypes = { events: PropTypes.arrayOf(PropTypes.object) };

export default AIAlerts;
