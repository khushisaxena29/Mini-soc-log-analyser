import { useState } from 'react';
import { useOutletContext } from 'react-router-dom';
import usePolling from '../hooks/usePolling';
import { getAlerts } from '../services/api';
import Async from '../components/States';
import AlertTable from '../components/AlertTable';
import { SEVERITIES } from '../utils/format';
export default function Alerts() {
  const { interval, version } = useOutletContext();
  const [severity, setSeverity] = useState('');
  const [limit, setLimit] = useState(100);
  const q = usePolling(s => getAlerts({ limit, severity: severity || undefined }, s), interval, `${severity}${limit}${version}`);
  return (<><h1 className="text-2xl font-semibold">Security alerts</h1>
    <div className="flex flex-wrap gap-2">{['', ...SEVERITIES].map(s => <button key={s} aria-pressed={severity === s} onClick={() => setSeverity(s)} className={`field ${severity === s ? '!border-accent text-accent' : ''}`}>{s || 'All'}</button>)}
      <select aria-label="Result limit" className="field" value={limit} onChange={e => setLimit(+e.target.value)}>{[50, 100, 500, 1000].map(n => <option key={n} value={n}>Latest {n}</option>)}</select></div>
    <Async q={q}>{rows => <AlertTable rows={rows} />}</Async></>);
}
