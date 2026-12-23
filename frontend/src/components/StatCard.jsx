function StatCard({ title, value, detail, icon }) {
    return (
        <article className="stat-card">
            <span className="stat-icon">{icon}</span>

            <p>{title}</p>

            <h2>{value}</h2>

            <small>{detail}</small>
        </article>
    );
}

export default StatCard;