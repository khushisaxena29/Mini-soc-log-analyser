import { ResponsiveContainer } from 'recharts';
import { EmptyState } from './States';
export default function ChartCard({ title, data, min = 1, children }) {
  return (<section className="panel p-4 min-w-0"><h2 className="font-medium mb-3">{title}</h2>
    {!data ? <EmptyState text="No data available." /> : data.length < min ? <EmptyState text={min > 1 ? 'Not enough history to draw a trend yet.' : 'No records yet.'} /> :
      <div className="h-64"><ResponsiveContainer>{children}</ResponsiveContainer></div>}
  </section>);
}
