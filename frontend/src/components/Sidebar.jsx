function Sidebar() {
    return (
        <aside className="sidebar">
            <div className="brand">
                <h2>🛡️ BLUE TEAM</h2>
                <span>SECURITY OPERATIONS</span>
            </div>

            <nav>
                <a href="#dashboard" className="active">▦ Dashboard</a>
                <a href="#siem">◉ Monitorización SIEM</a>
                <a href="#ia">◈ Inteligencia Artificial</a>
                <a href="#soar">⚡ SOAR</a>
                <a href="#waf">⛨ Firewall WAF</a>
                <a href="#events">▤ Eventos y logs</a>
            </nav>

            <div className="sidebar-footer">
                <span className="online-dot"></span>
                Laboratorio operativo
            </div>
        </aside>
    );
}

export default Sidebar;