
import PropTypes from 'prop-types';

function StatCard({ title, value, detail, icon, tone = 'blue' }) {
    return (
        <article className={`stat-card stat-card-${tone}`}>
            <div className="stat-card-header">
                <p>{title}</p>
                <span className="stat-icon">{icon}</span>
            </div>

            <h2>{value}</h2>

            <small>{detail}</small>
        </article>
    );
}

StatCard.propTypes = {
    title: PropTypes.node,
    value: PropTypes.node,
    detail: PropTypes.node,
    icon: PropTypes.node,
    tone: PropTypes.oneOf(['blue', 'amber', 'green', 'cyan'])
};

export default StatCard;
