export default function StatCard({ title, value, note, icon: Icon, color = '#38d6ee' }) {
  return (<div className="panel p-4 border-l-4 transition-colors hover:border-accent" style={{ borderLeftColor: color }}>
    <div className="flex justify-between text-sm text-slate-400">{title}<Icon size={18} style={{ color }} /></div>
    <div className="text-3xl font-semibold mt-2 tabular-nums">{value ?? '—'}</div>
    <div className="text-xs text-slate-400 mt-1">{note}</div>
  </div>);
}
