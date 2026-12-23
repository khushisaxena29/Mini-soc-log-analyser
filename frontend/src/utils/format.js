export const SEVERITIES = ['HIGH', 'MEDIUM', 'LOW'];
export const COLORS = { CRITICAL: '#ff4d5e', HIGH: '#ff913d', MEDIUM: '#f5d04c', LOW: '#38d6ee' };
export const EVENT_TYPES = ['auth_failure', 'session_opened', 'session_closed', 'sudo_command'];
export const toDate = v => { const d = new Date(String(v ?? '').replace(' ', 'T')); return isNaN(d) ? null : d; };
export const fmt = v => toDate(v)?.toLocaleString() ?? v ?? '—';
export const label = v => String(v ?? '—').replaceAll('_', ' ').toLowerCase().replace(/^./, c => c.toUpperCase());
export const countBy = (rows, key) => Object.entries(rows.reduce((a, r) => ((a[r[key]] = (a[r[key]] || 0) + 1), a), {})).map(([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count);
// Groups records by hour (span under 2 days) or by day. Never invents values.
export function timeline(rows, series) {
  const dated = rows.map(r => [toDate(r.event_time), r]).filter(x => x[0]).sort((a, b) => a[0] - b[0]);
  if (!dated.length) return [];
  const hourly = dated.at(-1)[0] - dated[0][0] < 1728e5;
  const out = new Map();
  for (const [d, r] of dated) {
    const name = d.toLocaleString([], hourly ? { month: 'short', day: 'numeric', hour: '2-digit' } : { year: '2-digit', month: 'short', day: 'numeric' });
    const b = out.get(name) || { name, total: 0, ...Object.fromEntries(series.map(s => [s, 0])) };
    b.total++; if (r.severity in b) b[r.severity]++; out.set(name, b);
  }
  return [...out.values()];
}
