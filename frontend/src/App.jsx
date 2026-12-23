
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

function App() {
  const [events, setEvents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [activePage, setActivePage] = useState('dashboard');

  useEffect(() => {
    const loadEvents = async () => {
      try {
        const response = await fetch(
          'http://localhost:3001/api/events'
        );

        if (!response.ok) {
          throw new Error('No se pudieron cargar los eventos');
        }

        const data = await response.json();
        setEvents(data.events || []);
        setError('');
      } catch (err) {
        setError(err.message);
      } finally {
        setLoading(false);
      }
    };

    loadEvents();

    const interval = setInterval(loadEvents, 5000);

    return () => clearInterval(interval);
  }, []);

  const totalEvents = events.length;

  const blockedEvents = events.filter(
    event => event.event === 'ip_blocked'
  ).length;

  const failedLogins = events.filter(
    event =>
      event.event === 'login_attempt' &&
      event.status === 'FAILED'
  ).length;

  const stats = [
    {
      title: 'Eventos recibidos',
      value: totalEvents,
      detail: 'Últimos 100 registros',
      icon: '📊'
    },
    {
      title: 'Intentos fallidos',
      value: failedLogins,
      detail: 'Login rechazados',
      icon: '⚠️'
    },
    {
      title: 'Bloqueos registrados',
      value: blockedEvents,
      detail: 'Eventos SOAR',
      icon: '🛡️'
    },
    {
      title: 'Estado del SIEM',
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
        <Header />

        {activePage === 'dashboard' && (
          <>
            <section className="stats-grid">
              {stats.map(stat => (
                <StatCard key={stat.title} {...stat} />
              ))}
            </section>

            <SecurityCharts events={events} />
            <AIAlerts events={events} />

            {loading && <p>Cargando eventos...</p>}

            {error && (
              <p className="error-message">
                Error de conexión: {error}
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
            <p>Monitorización y análisis de eventos de seguridad.</p>
            <EventsTable events={events} />
          </section>
        )}

        {activePage === 'ia' && (
          <section className="page-section">
            <h2>🧠 Inteligencia Artificial</h2>
            <AIAlerts events={events} />
          </section>
        )}

        {activePage === 'soar' && (
          <section className="page-section">
            <SOARPanel events={events} />
          </section>
        )}

        {activePage === 'waf' && (
          <section className="page-section">
            <WAFPanel events={events} />
          </section>
        )}

        {activePage === 'events' && (
          <section className="page-section">
            <h2>📋 Eventos y logs</h2>
            {loading && <p>Cargando eventos...</p>}
            {error && <p className="error-message">{error}</p>}
            {!loading && !error && (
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
