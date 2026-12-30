import PropTypes from 'prop-types';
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

StatCard.propTypes = {
    title: PropTypes.node,
    value: PropTypes.node,
    detail: PropTypes.node,
    icon: PropTypes.node
};

export default StatCard;