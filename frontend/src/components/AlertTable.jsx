import DataTable from './DataTable';
import { COLORS, fmt, label } from '../utils/format';
const columns = [
  { key: 'alert_type', title: 'Alert type', render: label },
  { key: 'severity', title: 'Severity', render: s => <span className="border rounded px-2 py-0.5 text-xs" style={{ color: COLORS[s], borderColor: COLORS[s] }}>{s}</span> },
  { key: 'username', title: 'Username' }, { key: 'source_ip', title: 'Source IP' },
  { key: 'event_time', title: 'Event time', render: fmt }, { key: 'description', title: 'Description' }];
export default function AlertTable({ rows }) {
  return <DataTable rows={rows} columns={columns} rowKey="id" search={['alert_type', 'username', 'source_ip', 'description']} />;
}
