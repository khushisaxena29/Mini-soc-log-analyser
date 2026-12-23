import { useOutletContext } from 'react-router-dom';
import { API_URL } from '../services/api';
export default function Settings() {
  const { interval, setInterval } = useOutletContext();
  return (<><h1 className="text-2xl font-semibold">Settings</h1>
    <div className="panel p-4 space-y-4">
      <label className="flex flex-wrap items-center gap-3">Auto-refresh
        <select className="field" value={interval} onChange={e => setInterval(+e.target.value)}><option value={0}>Off</option><option value={10000}>Every 10 seconds</option><option value={15000}>Every 15 seconds</option><option value={60000}>Every minute</option></select></label>
      <p className="text-sm text-slate-400">API address: {API_URL}. To change it, edit VITE_API_URL in frontend/.env and restart the dev server.</p>
    </div></>);
}
