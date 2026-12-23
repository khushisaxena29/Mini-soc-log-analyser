import { useOutletContext } from 'react-router-dom';
import StatusIndicator from '../components/StatusIndicator';
import { ErrorState } from '../components/States';
import { API_URL } from '../services/api';
export default function Health() {
  const { health, alerts, events } = useOutletContext();
  const h = health.error ? null : health.data;
  const api = q => q.error ? ['bad', 'Failing'] : q.data ? ['ok', 'Responding'] : ['wait', 'Checking'];
  const rows = [
    ['Backend', health.error ? ['bad', 'Unreachable'] : h ? [h.status === 'healthy' ? 'ok' : 'bad', h.status] : ['wait', 'Checking']],
    ['Database', h ? [h.database === 'connected' ? 'ok' : 'bad', h.database.replace('_', ' ')] : ['wait', 'Unknown']],
    ['Alerts API', api(alerts)], ['Endpoint events API', api(events)]];
  return (<><h1 className="text-2xl font-semibold">System health</h1>
    {health.error && <ErrorState message={health.error} onRetry={health.refresh} />}
    <div className="panel divide-y divide-line">{rows.map(([n, [s, t]]) => <div key={n} className="flex justify-between p-4">{n}<StatusIndicator state={s} text={t} /></div>)}</div>
    <p className="text-sm text-slate-400">Last successful health check: {health.updated?.toLocaleString() ?? 'none yet'}. API address: {API_URL}</p></>);
}
