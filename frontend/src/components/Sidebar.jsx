import PropTypes from 'prop-types';

function Sidebar({ activePage, setActivePage }) {
    const menuItems = [
        { id: 'dashboard', label: '▦ Dashboard' },
        { id: 'siem', label: '◉ Monitorización SIEM' },
        { id: 'ia', label: '◈ Inteligencia Artificial' },
        { id: 'soar', label: '⚡ SOAR' },
        { id: 'waf', label: '⛨ Firewall WAF' },
        { id: 'events', label: '▤ Eventos y logs' }
    ];

    return (
        <aside className="sidebar">
            <div className="brand">
                <h2>🛡️ BLUE TEAM</h2>
                <span>SECURITY OPERATIONS</span>
            </div>

            <nav>
                {menuItems.map(item => (
                    <button
                        key={item.id}
                        className={activePage === item.id ? 'active' : ''}
                        onClick={() => setActivePage(item.id)}
                    >
                        {item.label}
                    </button>
                ))}
            </nav>

            <div className="sidebar-footer">
                <span className="online-dot"></span>
                Laboratorio operativo
            </div>
        </aside>
    );
}

Sidebar.propTypes = {
    activePage: PropTypes.string.isRequired,
    setActivePage: PropTypes.func.isRequired
};

export default Sidebar;
