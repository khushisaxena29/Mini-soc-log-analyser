import { useState } from 'react';
import { useOutletContext } from 'react-router-dom';
import usePolling from '../hooks/usePolling';
import { getEvents } from '../services/api';
import Async from '../components/States';
import EventTable from '../components/EventTable';
import { EVENT_TYPES, label } from '../utils/format';
export default function Explorer() {
  const { interval, version } = useOutletContext();
  const [type, setType] = useState('');
  const [hours, setHours] = useState(0);
  const [limit, setLimit] = useState(100);
  const q = usePolling(s => getEvents({ limit, event_type: type || undefined, since_epoch: hours ? Date.now() / 1000 - hours * 3600 : undefined }, s), interval, `${type}|${hours}|${limit}|${version}`);
  return (<><h1 className="text-2xl font-semibold">Event explorer</h1>
    <div className="flex flex-wrap gap-2">
      <select aria-label="Event type" className="field" value={type} onChange={e => setType(e.target.value)}><option value="">All event types</option>{EVENT_TYPES.map(t => <option key={t} value={t}>{label(t)}</option>)}</select>
      <select aria-label="Time range" className="field" value={hours} onChange={e => setHours(+e.target.value)}><option value={0}>All time</option><option value={1}>Last hour</option><option value={24}>Last 24 hours</option><option value={168}>Last 7 days</option></select>
      <select aria-label="Result limit" className="field" value={limit} onChange={e => setLimit(+e.target.value)}>{[100, 500, 1000].map(n => <option key={n} value={n}>Latest {n}</option>)}</select></div>
    <Async q={q}>{rows => <EventTable rows={rows} />}</Async></>);
}
