import PropTypes from 'prop-types';

import {
    ResponsiveContainer,
    BarChart,
    Bar,
    XAxis,
    YAxis,
    Tooltip,
    CartesianGrid,
    PieChart,
    Pie,
    Cell,
    Legend
} from 'recharts';

function SecurityCharts({ events = [] }) {
    const severityData = [
        {
            name: 'Baja',
            value: events.filter(e =>
                (e.event_severity || e.severity || '').toLowerCase() === 'low'
            ).length
        },
        {
            name: 'Media',
            value: events.filter(e =>
                (e.event_severity || e.severity || '').toLowerCase() === 'medium'
            ).length
        },
        {
            name: 'Alta',
            value: events.filter(e =>
                (e.event_severity || e.severity || '').toLowerCase() === 'high'
            ).length
        }
    ];

    const hourlyData = {};

    events.forEach(event => {
        if (!event.timestamp) return;

        const hour = new Date(event.timestamp).toLocaleTimeString(
            'es-ES',
            { hour: '2-digit', minute: '2-digit' }
        );

        hourlyData[hour] = (hourlyData[hour] || 0) + 1;
    });

    const activityData = Object.entries(hourlyData)
        .map(([hora, total]) => ({ hora, total }))
        .reverse();

    const colors = ['#22c55e', '#eab308', '#ef4444'];

    return (
        <div className="charts-grid">
            <section className="panel chart-panel">
                <div className="panel-heading">
                    <h2>Eventos por severidad</h2>
                    <span>Últimos 100 eventos</span>
                </div>

                <ResponsiveContainer width="100%" height={280}>
                    <PieChart>
                        <Pie
                            data={severityData}
                            dataKey="value"
                            nameKey="name"
                            cx="50%"
                            cy="50%"
                            outerRadius={90}
                            label
                        >
                            {severityData.map((entry, index) => (
                                <Cell key={entry.name} fill={colors[index]} />
                            ))}
                        </Pie>
                        <Tooltip />
                        <Legend />
                    </PieChart>
                </ResponsiveContainer>
            </section>

            <section className="panel chart-panel">
                <div className="panel-heading">
                    <h2>Actividad de seguridad</h2>
                    <span>Eventos por hora</span>
                </div>

                <ResponsiveContainer width="100%" height={280}>
                    <BarChart data={activityData}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
                        <XAxis dataKey="hora" stroke="#94a3b8" />
                        <YAxis stroke="#94a3b8" />
                        <Tooltip />
                        <Bar dataKey="total" fill="#38bdf8" name="Eventos" />
                    </BarChart>
                </ResponsiveContainer>
            </section>
        </div>
    );
}

SecurityCharts.propTypes = { events: PropTypes.arrayOf(PropTypes.object) };

export default SecurityCharts;
