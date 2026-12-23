import { NavLink } from 'react-router-dom';
import { LayoutDashboard, ShieldAlert, Monitor, Search, BarChart3, HeartPulse, Settings, Shield, PanelLeft } from 'lucide-react';
const links = [['/', 'Overview', LayoutDashboard], ['/alerts', 'Security Alerts', ShieldAlert], ['/endpoints', 'Endpoint Monitoring', Monitor], ['/events', 'Event Explorer', Search], ['/analytics', 'Analytics', BarChart3], ['/health', 'System Health', HeartPulse], ['/settings', 'Settings', Settings]];
export default function Sidebar({ collapsed, toggle }) {
  return (<aside className={`sticky top-0 h-screen shrink-0 border-r border-line bg-panel p-2 transition-all w-14 ${collapsed ? '' : 'md:w-60'}`}>
    <div className="flex items-center gap-2 p-2 font-semibold text-lg"><Shield className="text-accent shrink-0" />{!collapsed && <span className="hidden md:inline">MINI SOC</span>}</div>
    <nav className="mt-3 space-y-1">{links.map(([to, name, Icon]) => <NavLink key={to} to={to} end title={name} aria-label={name} className={({ isActive }) => `flex gap-3 p-2.5 rounded-md text-sm border-l-2 ${isActive ? 'border-accent bg-blue/20 text-white' : 'border-transparent text-slate-400 hover:bg-white/5'}`}>
      <Icon size={18} className="shrink-0" />{!collapsed && <span className="hidden md:inline">{name}</span>}</NavLink>)}</nav>
    <button onClick={toggle} aria-label="Toggle sidebar" className="hidden md:block p-2.5 mt-4 text-slate-400"><PanelLeft size={18} /></button>
  </aside>);
}
