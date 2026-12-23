const tone = { ok: 'bg-emerald-400', bad: 'bg-red-500', wait: 'bg-slate-500' };
export default function StatusIndicator({ state, text }) {
  return <span className="inline-flex items-center gap-2 text-sm"><span className={`w-2.5 h-2.5 rounded-full ${tone[state]}`} />{text}</span>;
}
