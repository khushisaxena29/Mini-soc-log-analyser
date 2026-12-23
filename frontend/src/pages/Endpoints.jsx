import { useState } from 'react';
import { useOutletContext } from 'react-router-dom';
import Async, { EmptyState } from '../components/States';
import EventTable from '../components/EventTable';
import { EVENT_TYPES, countBy, fmt, label } from '../utils/format';
export default function Endpoints() {
  const { events } = useOutletContext();
  const [type, setType] = useState('');
  return (<><h1 className="text-2xl font-semibold">Endpoint monitoring</h1>
    <Async q={events}>{all => {
      const rows = type ? all.filter(e => e.event_type === type) : all;
      return (<>
        <p className="text-sm text-slate-400">Latest event: {all[0] ? fmt(all[0].event_time) : 'none'}. Checked {events.updated.toLocaleTimeString()}. Filters apply to the latest 1000 events.</p>
        <div className="flex flex-wrap gap-2">{['', ...EVENT_TYPES].map(t => <button key={t} aria-pressed={type === t} onClick={() => setType(t)} className={`field ${type === t ? '!border-accent text-accent' : ''}`}>{t ? label(t) : 'All'}</button>)}</div>
        <div className="flex flex-wrap gap-2">{countBy(all, 'hostname').map(h => <span key={h.name} className="panel px-3 py-2 text-sm">{h.name}: {h.count} events</span>)}</div>
        <section className="panel p-4"><h2 className="font-medium mb-3">Latest activity</h2>
          {!rows.length ? <EmptyState text="No events for this filter." /> : <ol className="border-l border-line ml-1 space-y-3">{rows.slice(0, 8).map(e => <li key={e.event_id} className="pl-4 relative text-sm before:absolute before:-left-1 before:top-1.5 before:w-2 before:h-2 before:rounded-full before:bg-accent">
            <span className="text-slate-400">{fmt(e.event_time)}</span> <strong className="font-medium">{label(e.event_type)}</strong> on {e.hostname}<div className="text-slate-400 break-words">{e.description}</div></li>)}</ol>}
        </section>
        <EventTable rows={rows} />
      </>);
    }}</Async></>);
}
