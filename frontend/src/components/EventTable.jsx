import DataTable from './DataTable';
import { fmt, label } from '../utils/format';
const columns = [
  { key: 'hostname', title: 'Hostname' }, { key: 'event_type', title: 'Event type', render: label },
  { key: 'username', title: 'Username' }, { key: 'process', title: 'Process' }, { key: 'process_pid', title: 'PID' },
  { key: 'event_time', title: 'Time', render: fmt }, { key: 'description', title: 'Description' }];
export default function EventTable({ rows }) {
  return <DataTable rows={rows} columns={columns} rowKey="event_id" search={['hostname', 'username', 'process', 'description']} />;
}
