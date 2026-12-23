import { BarChart, Bar, Cell, AreaChart, Area, XAxis, YAxis, Tooltip, Legend } from 'recharts';
import ChartCard from './ChartCard';
import { COLORS, SEVERITIES, countBy, label, timeline } from '../utils/format';
const tip = { contentStyle: { background: '#0a1020', border: '1px solid #22304d' }, cursor: { fill: '#ffffff0a' } };
const axis = { stroke: '#8394b3', fontSize: 12 };
const bars = (title, data, color) => (
  <ChartCard title={title} data={data}>
    <BarChart data={data}><XAxis dataKey="name" {...axis} tickFormatter={label} /><YAxis allowDecimals={false} {...axis} /><Tooltip {...tip} />
      <Bar dataKey="count">{data?.map(d => <Cell key={d.name} fill={color(d.name)} />)}</Bar></BarChart>
  </ChartCard>);
const area = (title, data, keys) => (
  <ChartCard title={title} data={data} min={2}>
    <AreaChart data={data}><XAxis dataKey="name" {...axis} /><YAxis allowDecimals={false} {...axis} /><Tooltip {...tip} />{keys.length > 1 && <Legend />}
      {keys.map(k => <Area key={k} dataKey={k} stackId="a" stroke={COLORS[k] || '#4d7cff'} fill={COLORS[k] || '#4d7cff'} fillOpacity={0.25} />)}</AreaChart>
  </ChartCard>);
export default function Charts({ alerts, events }) {
  return (<div className="grid lg:grid-cols-2 gap-4">
    {bars('Alerts by severity', alerts && countBy(alerts, 'severity'), n => COLORS[n])}
    {bars('Endpoint events by type', events && countBy(events, 'event_type'), () => '#9b7bea')}
    {area('Endpoint activity over time', events && timeline(events, []), ['total'])}
    {area('Alert trends by severity', alerts && timeline(alerts, SEVERITIES), SEVERITIES)}
  </div>);
}
