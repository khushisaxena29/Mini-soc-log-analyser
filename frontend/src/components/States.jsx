export const LoadingState = () => <p role="status" className="p-8 text-center text-slate-400 animate-pulse">Loading data…</p>;
export const EmptyState = ({ text }) => <p className="p-8 text-center text-slate-400">{text}</p>;
export const ErrorState = ({ message, onRetry }) => (
  <div role="alert" className="border border-red-500/50 bg-red-500/10 rounded-lg p-4 text-sm flex flex-wrap gap-3 justify-between">
    <span>{message}</span><button onClick={onRetry} className="underline">Try again</button>
  </div>);
// Shows loading, error or content. Stale data stays visible under an error.
export default function Async({ q, children }) {
  return (<div className="space-y-4">
    {q.error && <ErrorState message={q.data ? `${q.error} Showing data from ${q.updated.toLocaleTimeString()}.` : q.error} onRetry={q.refresh} />}
    {q.data ? children(q.data) : q.loading && <LoadingState />}
  </div>);
}
