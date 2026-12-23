import { Fragment, useState } from 'react';
import { EmptyState } from './States';
const SIZE = 20;
function details(row) {
  try { return { ...row, details_json: JSON.parse(row.details_json) }; } catch { return row; }
}
export default function DataTable({ rows, columns, rowKey, search }) {
  const [q, setQ] = useState('');
  const [sort, setSort] = useState(null);
  const [page, setPage] = useState(0);
  const [open, setOpen] = useState(null);
  let shown = rows.filter(r => search.some(k => String(r[k] ?? '').toLowerCase().includes(q.toLowerCase())));
  if (sort) shown = [...shown].sort((a, b) => sort.dir * String(a[sort.key] ?? '').localeCompare(String(b[sort.key] ?? ''), undefined, { numeric: true }));
  const pages = Math.max(1, Math.ceil(shown.length / SIZE));
  const at = Math.min(page, pages - 1);
  return (<div className="panel">
    <input className="field m-3 w-[calc(100%-1.5rem)] sm:w-80" placeholder={`Search ${search.join(', ').replaceAll('_', ' ')}`} value={q} onChange={e => { setQ(e.target.value); setPage(0); }} />
    <div className="overflow-x-auto"><table className="w-full text-sm text-left">
      <thead className="text-slate-400"><tr>{columns.map(c => <th key={c.key} className="p-3 font-medium whitespace-nowrap" aria-sort={sort?.key === c.key ? (sort.dir > 0 ? 'ascending' : 'descending') : 'none'}>
        <button onClick={() => setSort({ key: c.key, dir: sort?.key === c.key ? -sort.dir : 1 })}>{c.title}{sort?.key === c.key && (sort.dir > 0 ? ' ↑' : ' ↓')}</button></th>)}<th /></tr></thead>
      <tbody>{shown.slice(at * SIZE, (at + 1) * SIZE).map(r => <Fragment key={r[rowKey]}>
        <tr className="border-t border-line hover:bg-white/5">
          {columns.map(c => <td key={c.key} className="p-3 align-top max-w-xs break-words">{c.render ? c.render(r[c.key]) : r[c.key] ?? '—'}</td>)}
          <td className="p-3"><button className="text-accent" aria-expanded={open === r[rowKey]} onClick={() => setOpen(open === r[rowKey] ? null : r[rowKey])}>{open === r[rowKey] ? 'Hide' : 'Details'}</button></td>
        </tr>
        {open === r[rowKey] && <tr><td colSpan={columns.length + 1} className="p-3 bg-bg"><pre className="text-xs whitespace-pre-wrap break-all">{JSON.stringify(details(r), null, 2)}</pre></td></tr>}
      </Fragment>)}</tbody>
    </table></div>
    {!shown.length && <EmptyState text={rows.length ? 'No records match your search.' : 'No records returned for this filter.'} />}
    <div className="flex justify-between items-center p-3 text-sm text-slate-400"><span>{shown.length} records, page {at + 1} of {pages}</span>
      <span className="flex gap-2"><button className="field disabled:opacity-40" disabled={!at} onClick={() => setPage(at - 1)}>Previous</button>
        <button className="field disabled:opacity-40" disabled={at >= pages - 1} onClick={() => setPage(at + 1)}>Next</button></span></div>
  </div>);
}
