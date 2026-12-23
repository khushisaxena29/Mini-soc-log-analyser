import { useOutletContext } from 'react-router-dom';
import { BarChart, Bar, XAxis, YAxis, Tooltip } from 'recharts';
import Charts from '../components/Charts';
import ChartCard from '../components/ChartCard';
import { ErrorState } from '../components/States';
import { countBy } from '../utils/format';
export default function Analytics() {
  const { alerts, events } = useOutletContext();
  const top = (title, rows, key) => {
    const data = rows && countBy(rows.filter(r => r[key]), key).slice(0, 6);
    return (<ChartCard title={title} data={data}><BarChart data={data} layout="vertical"><XAxis type="number" allowDecimals={false} stroke="#8394b3" /><YAxis type="category" dataKey="name" width={110} stroke="#8394b3" fontSize={12} /><Tooltip contentStyle={{ background: '#0a1020' }} /><Bar dataKey="count" fill="#4d7cff" /></BarChart></ChartCard>);
  };
  return (<><h1 className="text-2xl font-semibold">Analytics</h1>
    <p className="text-sm text-slate-400">Calculated in your browser from the latest 1000 alerts and 1000 events.</p>
    {[alerts, events].map((q, i) => q.error && <ErrorState key={i} message={q.error} onRetry={q.refresh} />)}
    <Charts alerts={alerts.data} events={events.data} />
    <div className="grid lg:grid-cols-2 gap-4">{top('Top source IPs in alerts', alerts.data, 'source_ip')}{top('Most active users in events', events.data, 'username')}</div></>);
}
