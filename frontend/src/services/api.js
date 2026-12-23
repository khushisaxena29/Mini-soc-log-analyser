import axios from 'axios';
export const API_URL = import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000';
const http = axios.create({ baseURL: API_URL, timeout: 8000 });
export const getAlerts = (params, signal) => http.get('/api/alerts', { params, signal }).then(r => r.data.alerts);
export const getEvents = (params, signal) => http.get('/api/endpoint-events', { params, signal }).then(r => r.data.events);
// /health answers 503 with a JSON body when degraded, so that is a valid response
export const getHealth = signal => http.get('/health', { signal, validateStatus: s => s === 200 || s === 503 }).then(r => r.data);
