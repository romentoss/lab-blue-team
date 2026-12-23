
import { useEffect, useState } from 'react';

import './App.css';
import Sidebar from './components/Sidebar';
import Header from './components/Header';
import StatCard from './components/StatCard';
import EventsTable from './components/EventsTable';
import SecurityCharts from './components/SecurityCharts';
import AIAlerts from './components/AIAlerts';

function App() {
  const [events, setEvents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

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
      <Sidebar />

      <main className="main-content">
        <Header />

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

        <footer>
          BLUE TEAM LAB · SIEM + SOAR + ISOLATION FOREST
        </footer>
      </main>
    </div>
  );
}

export default App;
