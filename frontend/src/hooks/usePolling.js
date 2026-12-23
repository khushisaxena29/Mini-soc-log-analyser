import { useCallback, useEffect, useRef, useState } from 'react';
// Schedules the next request only after the previous one settles, so polls never overlap.
export default function usePolling(fn, interval, key = '') {
  const [state, set] = useState({ data: null, error: null, loading: true, updated: null });
  const run = useRef(() => {});
  const latest = useRef(fn);
  latest.current = fn;
  useEffect(() => {
    let timer, busy = false, dead = false;
    const ctrl = new AbortController();
    set({ data: null, error: null, loading: true, updated: null });
    const tick = async () => {
      if (busy || dead) return;
      busy = true; clearTimeout(timer);
      set(s => ({ ...s, loading: true }));
      try {
        const data = await latest.current(ctrl.signal);
        if (!dead) set({ data, error: null, loading: false, updated: new Date() });
      } catch (e) {
        const msg = e.response ? `API returned ${e.response.status}: ${JSON.stringify(e.response.data?.detail ?? '')}` : `Cannot reach the API (${e.message}). Check that the backend is running and CORS is enabled.`;
        if (!dead) { console.error(e); set(s => ({ ...s, error: msg, loading: false })); }
      }
      busy = false;
      if (!dead && interval) timer = setTimeout(tick, interval);
    };
    run.current = tick; tick();
    return () => { dead = true; ctrl.abort(); clearTimeout(timer); };
  }, [interval, key]);
  const refresh = useCallback(() => run.current(), []);
  return { ...state, refresh };
}
