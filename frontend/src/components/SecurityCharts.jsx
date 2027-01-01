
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
    const severityConfig = [
        { name: 'Baja', key: 'low', color: '#22c55e' },
        { name: 'Media', key: 'medium', color: '#eab308' },
        { name: 'Alta', key: 'high', color: '#ef4444' },
        { name: 'Sin clasificar', key: 'unknown', color: '#64748b' }
    ];

    const severityCounts = events.reduce((counts, event) => {
        const severity = (
            event.event_severity ||
            event.severity ||
            ''
        ).toLowerCase();

        const key = severityConfig.some(item => item.key === severity)
            ? severity
            : 'unknown';

        counts[key] = (counts[key] || 0) + 1;
        return counts;
    }, {});

    const severityData = severityConfig
        .map(item => ({
            name: item.name,
            value: severityCounts[item.key] || 0,
            color: item.color
        }))
        .filter(item => item.value > 0);

    const hourlyCounts = {};

    events.forEach(event => {
        if (!event.timestamp) return;

        const date = new Date(event.timestamp);

        if (Number.isNaN(date.getTime())) return;

        date.setMinutes(0, 0, 0);

        const hourKey = date.getTime();

        hourlyCounts[hourKey] = (hourlyCounts[hourKey] || 0) + 1;
    });

    const activityData = Object.entries(hourlyCounts)
        .map(([timestamp, total]) => ({
            hora: new Date(Number(timestamp)).toLocaleTimeString('es-ES', {
                day: '2-digit',
                month: '2-digit',
                hour: '2-digit'
            }),
            total,
            timestamp: Number(timestamp)
        }))
        .sort((a, b) => a.timestamp - b.timestamp);

    const totalClassified = severityData.reduce(
        (total, item) => total + item.value,
        0
    );

    const CustomTooltip = ({ active, payload, label }) => {
        if (!active || !payload || !payload.length) return null;

        return (
            <div className="chart-tooltip">
                <strong>{label}</strong>
                <p>{payload[0].value} eventos</p>
            </div>
        );
    };

    return (
        <div className="charts-grid">
            <section className="panel chart-panel">
                <div className="panel-heading">
                    <h2>Eventos por severidad</h2>
                    <span>Últimos {events.length} eventos</span>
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
                            label={({ name, percent }) =>
                                `${name} ${(percent * 100).toFixed(0)}%`
                            }
                        >
                            {severityData.map(entry => (
                                <Cell key={entry.name} fill={entry.color} />
                            ))}
                        </Pie>
                        <Tooltip />
                        <Legend />
                    </PieChart>
                </ResponsiveContainer>

                <p className="chart-summary">
                    Total clasificado: {totalClassified} eventos
                </p>
            </section>

            <section className="panel chart-panel">
                <div className="panel-heading">
                    <h2>Actividad de seguridad</h2>
                    <span>Eventos por hora · Últimos {events.length}</span>
                </div>

                <ResponsiveContainer width="100%" height={280}>
                    <BarChart data={activityData}>
                        <CartesianGrid
                            strokeDasharray="3 3"
                            stroke="#334155"
                        />
                        <XAxis
                            dataKey="hora"
                            stroke="#94a3b8"
                            tick={{ fontSize: 11 }}
                        />
                        <YAxis
                            stroke="#94a3b8"
                            allowDecimals={false}
                        />
                        <Tooltip content={<CustomTooltip />} />
                        <Bar
                            dataKey="total"
                            fill="#38bdf8"
                            name="Eventos"
                            radius={[4, 4, 0, 0]}
                        />
                    </BarChart>
                </ResponsiveContainer>
            </section>
        </div>
    );
}

SecurityCharts.propTypes = {
    events: PropTypes.arrayOf(PropTypes.object)
};

export default SecurityCharts;
