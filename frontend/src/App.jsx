
import { useEffect, useState } from 'react';
import './App.css';

import Sidebar from './components/Sidebar';
import Header from './components/Header';
import StatCard from './components/StatCard';
import EventsTable from './components/EventsTable';
import SecurityCharts from './components/SecurityCharts';
import AIAlerts from './components/AIAlerts';
import SOARPanel from './components/SOARPanel';
import WAFPanel from './components/WAFPanel';

const API_URL = import.meta.env.VITE_API_URL || 'http://localhost:3001';

function App() {
  const [events, setEvents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [activePage, setActivePage] = useState('dashboard');
  const [lastUpdated, setLastUpdated] = useState(null);

  useEffect(() => {
    let active = true;
    let interval;

    const loadEvents = async () => {
      try {
        const response = await fetch(`${API_URL}/api/events`);

        if (!response.ok) {
          throw new Error('No se pudieron cargar los eventos');
        }

        const data = await response.json();

        if (!active) return;

        setEvents(Array.isArray(data.events) ? data.events : []);
        setLastUpdated(new Date());
        setError('');
      } catch (err) {
        if (active) {
          setError(err.message || 'Error de conexión con la API');
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    };

    loadEvents();

    // Evita solapar peticiones si una actualización tarda demasiado.
    interval = setInterval(() => {
      loadEvents();
    }, 5000);

    return () => {
      active = false;
      clearInterval(interval);
    };
  }, []);

  // Separar tráfico HTTP de eventos de seguridad.
  const securityEvents = events.filter(event => {
    const eventName = (
      event.event || event.event_type || ''
    ).toLowerCase();

    return eventName !== 'http_request';
  });

  const totalEvents = securityEvents.length;

  const blockedEvents = securityEvents.filter(
    event => event.event === 'ip_blocked'
  ).length;

  const failedLogins = securityEvents.filter(
    event =>
      event.event === 'login_attempt' &&
      event.status === 'FAILED'
  ).length;

  const stats = [
    {
      title: 'Eventos de seguridad',
      value: totalEvents,
      detail: 'Sin telemetría HTTP',
      icon: '📊'
    },
    {
      title: 'Intentos fallidos',
      value: failedLogins,
      detail: 'Inicios de sesión rechazados',
      icon: '⚠️'
    },
    {
      title: 'Bloqueos registrados',
      value: blockedEvents,
      detail: 'Eventos SOAR',
      icon: '🛡️'
    },
    {
      title: 'Estado de conexión',
      value: loading ? 'Cargando' : error ? 'Error' : 'Conectado',
      detail: 'API REST',
      icon: '⚡'
    }
  ];

  return (
    <div className="dashboard">
      <Sidebar
        activePage={activePage}
        setActivePage={setActivePage}
      />

      <main className="main-content">
        <Header
          loading={loading}
          error={error}
          lastUpdated={lastUpdated}
        />

        {activePage === 'dashboard' && (
          <>
            <section className="stats-grid">
              {stats.map(stat => (
                <StatCard
                  key={stat.title}
                  {...stat}
                />
              ))}
            </section>

            <SecurityCharts events={events} />

            <AIAlerts events={events} />

            {loading && <p>Cargando eventos...</p>}

            {error && (
              <p className="error-message">
                Error: {error}
              </p>
            )}

            {!loading && !error && (
              <EventsTable events={events} />
            )}
          </>
        )}

        {activePage === 'siem' && (
          <section className="page-section">
            <h2>📡 Monitorización SIEM</h2>
            <EventsTable events={events} />
          </section>
        )}

        {activePage === 'ia' && (
          <section className="page-section">
            <h2>🧠 IA</h2>
            <AIAlerts events={events} />
          </section>
        )}

        {activePage === 'soar' && (
          <section className="page-section">
            <h2>🤖 SOAR</h2>
            <SOARPanel events={events} />
          </section>
        )}

        {activePage === 'waf' && (
          <section className="page-section">
            <h2>🛡️ WAF</h2>
            <WAFPanel events={events} />
          </section>
        )}

        {activePage === 'events' && (
          <section className="page-section">
            <h2>📋 Eventos</h2>

            {loading ? (
              <p>Cargando...</p>
            ) : error ? (
              <p className="error-message">{error}</p>
            ) : (
              <EventsTable events={events} />
            )}
          </section>
        )}

        <footer>
          BLUE TEAM LAB · SIEM + SOAR + ISOLATION FOREST
        </footer>
      </main>
    </div>
  );
}

export default App;
