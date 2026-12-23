function Header() {
    return (
        <header className="topbar">
            <div>
                <h1>Security Operations Center</h1>
                <p>Panel de monitorización y respuesta ante amenazas</p>
            </div>

            <div className="system-status">
                <span>●</span> SISTEMA ACTIVO
            </div>
        </header>
    );
}

export default Header;