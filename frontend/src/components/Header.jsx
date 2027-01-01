
import PropTypes from 'prop-types';

function Header({ loading, error, lastUpdated }) {
    const status = loading
        ? 'checking'
        : error
            ? 'offline'
            : 'online';

    const statusLabels = {
        checking: 'COMPROBANDO CONEXIÓN',
        offline: 'API DESCONECTADA',
        online: 'API CONECTADA'
    };

    const formattedTime = lastUpdated
        ? lastUpdated.toLocaleTimeString('es-ES', {
            hour: '2-digit',
            minute: '2-digit',
            second: '2-digit'
        })
        : 'Sin actualizar';

    return (
        <header className="topbar">
            <div>
                <h1>Security Operations Center</h1>
                <p>Panel de monitorización y respuesta ante amenazas</p>
            </div>

            <div className={`system-status status-${status}`}>
                <span className="status-indicator"></span>
                <div>
                    <strong>{statusLabels[status]}</strong>
                    <small>Última actualización: {formattedTime}</small>
                </div>
            </div>
        </header>
    );
}

Header.propTypes = {
    loading: PropTypes.bool.isRequired,
    error: PropTypes.string.isRequired,
    lastUpdated: PropTypes.instanceOf(Date)
};

export default Header;
