import React from "react";
import { useState } from 'react';
import { Outlet } from 'react-router-dom';
import Sidebar from '../components/Sidebar';
import Topbar from '../components/Topbar';
import usePolling from '../hooks/usePolling';
import { getAlerts, getEvents, getHealth } from '../services/api';
function saved(key, fallback) { try { return JSON.parse(localStorage.getItem(key)) ?? fallback; } catch { return fallback; } }
function save(key, v) { try { localStorage.setItem(key, JSON.stringify(v)); } catch (e) { console.warn(e); } }
export default function Layout() {
  const [collapsed, setCollapsed] = useState(() => saved('collapsed', false));
  const [interval, setInt] = useState(() => saved('interval', 15000));
  const [version, setVersion] = useState(0);
  const health = usePolling(getHealth, interval);
  const alerts = usePolling(s => getAlerts({ limit: 1000 }, s), interval);
  const events = usePolling(s => getEvents({ limit: 1000 }, s), interval);
  const authFails = usePolling(s => getEvents({ limit: 1000, event_type: 'auth_failure' }, s), interval);
  const refresh = () => setVersion(v => v + 1);
  const ctx = { health, alerts, events, authFails, interval, version,
    setInterval: v => { setInt(v); save('interval', v); } };
  return (<div className="flex min-h-screen">
    <Sidebar collapsed={collapsed} toggle={() => { save('collapsed', !collapsed); setCollapsed(!collapsed); }} />
    <div className="flex-1 min-w-0"><Topbar health={health} refresh={refresh} />
      <main className="p-4 lg:p-6 space-y-4 max-w-[1600px] mx-auto"><Outlet context={ctx} /></main></div>
  </div>);
}
