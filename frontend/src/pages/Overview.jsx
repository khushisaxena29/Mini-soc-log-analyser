import { useOutletContext } from 'react-router-dom';
import { Bell, OctagonAlert, TriangleAlert, Activity, KeyRound, Server } from 'lucide-react';
import StatCard from '../components/StatCard';
import Charts from '../components/Charts';
import Async from '../components/States';
import { healthState } from '../components/Topbar';
const total = list => list && (list.length === 1000 ? '1000+' : list.length);
export default function Overview() {
  const { alerts, events, authFails, health } = useOutletContext();
  const [state, text] = healthState(health);
  const error = alerts.error || events.error || authFails.error;
  const q = { data: alerts.data || events.data, error, updated: alerts.updated || events.updated, loading: alerts.loading, refresh: () => [alerts, events, authFails].forEach(x => x.refresh()) };
  return (<><h1 className="text-2xl font-semibold">Overview</h1>
    <Async q={q}>{() => <>
      <div className="grid sm:grid-cols-2 xl:grid-cols-3 gap-4">
        <StatCard title="Security alerts" value={total(alerts.data)} note="Stored alerts, up to the API limit of 1000" icon={Bell} />
        <StatCard title="Critical alerts" value="N/A" note="Backend has no critical severity" icon={OctagonAlert} color="#ff4d5e" />
        <StatCard title="High severity" value={alerts.data?.filter(a => a.severity === 'HIGH').length} note="Within fetched alerts" icon={TriangleAlert} color="#ff913d" />
        <StatCard title="Endpoint events" value={total(events.data)} note="Up to the API limit of 1000" icon={Activity} color="#9b7bea" />
        <StatCard title="Authentication failures" value={total(authFails.data)} note="Endpoint events only, not Wazuh auth history" icon={KeyRound} color="#f5d04c" />
        <StatCard title="Backend health" value={state === 'ok' ? 'Healthy' : state === 'bad' ? 'Down' : '…'} note={text} icon={Server} color={state === 'bad' ? '#ff4d5e' : '#34d399'} />
      </div>
      <Charts alerts={alerts.data} events={events.data} />
    </>}</Async></>);
}
