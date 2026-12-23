import { useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import StatusIndicator from './StatusIndicator';
export function healthState(h) {
  if (h.error) return ['bad', 'Backend unreachable'];
  if (!h.data) return ['wait', 'Checking backend'];
  return h.data.status === 'healthy' ? ['ok', 'Backend healthy'] : ['bad', 'Backend degraded'];
}
export default function Topbar({ health, refresh }) {
  const [now, setNow] = useState(new Date());
  useEffect(() => { const t = setInterval(() => setNow(new Date()), 1000); return () => clearInterval(t); }, []);
  const [state, text] = healthState(health);
  return (<header className="sticky top-0 z-10 flex flex-wrap gap-3 justify-between items-center border-b border-line bg-bg px-4 py-3">
    <StatusIndicator state={state} text={text} />
    <div className="flex items-center gap-3 text-sm text-slate-400"><time className="tabular-nums">{now.toLocaleString()}</time>
      <button onClick={refresh} className="field flex gap-2 items-center text-slate-200"><RefreshCw size={14} />Refresh</button></div>
  </header>);
}
