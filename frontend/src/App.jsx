import React from "react";
import { Routes, Route, Navigate } from 'react-router-dom';
import Layout from './layouts/Layout';
import Overview from './pages/Overview';
import Alerts from './pages/Alerts';
import Endpoints from './pages/Endpoints';
import Explorer from './pages/Explorer';
import Analytics from './pages/Analytics';
import Health from './pages/Health';
import Settings from './pages/Settings';
export default function App() {
  return (<Routes><Route element={<Layout />}>
    <Route index element={<Overview />} />
    <Route path="alerts" element={<Alerts />} />
    <Route path="endpoints" element={<Endpoints />} />
    <Route path="events" element={<Explorer />} />
    <Route path="analytics" element={<Analytics />} />
    <Route path="health" element={<Health />} />
    <Route path="settings" element={<Settings />} />
    <Route path="*" element={<Navigate to="/" replace />} />
  </Route></Routes>);
}
