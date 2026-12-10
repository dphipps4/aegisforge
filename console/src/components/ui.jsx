import React, { useEffect, useState, useCallback } from 'react';

export async function api(path, { method = 'GET', body } = {}) {
  const res = await fetch(`/api${path}`, {
    method,
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'aegis' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 401) {
    window.location.href = '/auth/login';
    throw new Error('Your sign-in has ended.');
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Something went wrong. Nothing was changed.');
  return data;
}

/** Load once, and again on demand. */
export function useLoad(path, every = 0) {
  const [state, set] = useState({ data: null, error: null, loading: true });
  const load = useCallback(async () => {
    try {
      set({ data: await api(path), error: null, loading: false });
    } catch (e) {
      set((s) => ({ ...s, error: e.message, loading: false }));
    }
  }, [path]);
  useEffect(() => {
    load();
    if (!every) return undefined;
    const t = setInterval(load, every);
    return () => clearInterval(t);
  }, [load, every]);
  return { ...state, reload: load };
}

export const LINKS = [
  ['Home', '/admin', 'home'], ['Alerts', '/admin/pages/Alerts', 'alerts'], ['Tuning', '/admin/pages/Tuning', 'tuning'],
  ['Ladder', '/admin/pages/Ladder', 'ladder'], ['Recovery', '/admin/pages/Recovery', 'recovery'], ['Channels', '/admin/pages/Channels', 'channels'],
];

export function TopBar({ active }) {
  const me = useLoad('/me');
  return (
    <header className="af-bar">
      <a className="af-logo" href="/admin"><img src="/static/logo.svg" alt="" width="22" height="26" />AegisForge</a>
      <nav>{LINKS.map(([label, href, key]) => <a key={key} href={href} className={key === active ? 'on' : ''}>{label}</a>)}</nav>
      <a className="af-adv" href="/admin/resources/falco_tuning">Advanced</a>
      <span className="af-who">{me.data ? <>Signed in as {me.data.email} · <a href="/auth/logout">Sign out</a></> : ''}</span>
    </header>
  );
}

export function Shell({ active, children }) {
  useEffect(() => {
    document.body.classList.add('af-page');
    return () => document.body.classList.remove('af-page');
  }, []);
  return (
    <div className="af-shell">
      <TopBar active={active} />
      <div className="af-pad">{children}</div>
    </div>
  );
}

export const Pill = ({ tone = 'grey', children }) => <span className={`af-pill ${tone}`}>{children}</span>;

export function Btn({ tone = '', onClick, disabled, children, title }) {
  return <button type="button" className={`af-btn ${tone}`} onClick={onClick} disabled={disabled} title={title}>{children}</button>;
}

export function Switch({ on, locked, onChange, label }) {
  return (
    <button
      type="button" role="switch" aria-checked={on} aria-label={label} disabled={locked}
      className={`af-sw ${on ? '' : 'off'} ${locked ? 'lock' : ''}`} onClick={() => onChange && onChange(!on)}
    />
  );
}

export const Row = ({ children, className = '' }) => <div className={`af-row ${className}`}>{children}</div>;

export const Problem = ({ text }) => (text ? <p className="af-problem" role="alert">{text}</p> : null);

export const Empty = ({ title, children }) => (
  <div className="af-empty"><p className="af-big">{title}</p><p className="af-sub">{children}</p></div>
);

const TIME = new Intl.DateTimeFormat('en-US', { hour: 'numeric', minute: '2-digit' });
const DAY = new Intl.DateTimeFormat('en-US', { month: 'long', day: 'numeric' });
export const clock = (iso) => TIME.format(new Date(iso));
export const day = (iso) => DAY.format(new Date(iso));

export function ago(iso, now = new Date()) {
  const s = Math.max(0, (now.getTime() - new Date(iso).getTime()) / 1000);
  if (s < 90) return 'just now';
  if (s < 3600) return `${Math.round(s / 60)} minutes ago`;
  if (s < 86400) { const h = Math.round(s / 3600); return `${h} ${h === 1 ? 'hour' : 'hours'} ago`; }
  const d = Math.round(s / 86400);
  return `${d} ${d === 1 ? 'day' : 'days'} ago`;
}

export const SERVER = { web: 'web server', data: 'data server', security: 'security server' };
export const DETECTOR = { falco: 'Falco', crowdsec: 'CrowdSec', wazuh: 'Wazuh' };
export const number = (n) => Number(n).toLocaleString('en-US');

export function seconds(sec) {
  const s = Math.round(Number(sec));
  if (!Number.isFinite(s)) return '';
  const m = Math.floor(s / 60);
  return m === 0 ? `${s} s` : `${m} min ${String(s % 60).padStart(2, '0')} s`;
}

/** The run's checks, each in plain words. */
export function Checks({ checks }) {
  if (!checks || !checks.length) return null;
  return (
    <ul className="af-checks">
      {checks.map((c, i) => (
        <li key={i}><Pill tone={c.ok ? 'ok' : 'red'}>{c.ok ? 'passed' : 'failed'}</Pill> <b>{c.name}</b>{c.detail ? <span> · {c.detail}</span> : null}</li>
      ))}
    </ul>
  );
}

/** Poll a tuning run until it ends, and say where it stands in plain words. */
export function RunStatus({ runId, onDone }) {
  const [run, setRun] = useState(null);
  const [error, setError] = useState('');
  useEffect(() => {
    let stop = false;
    let timer;
    const tick = async () => {
      try {
        const { run: r } = await api(`/runs/${runId}`);
        if (stop) return;
        setRun(r);
        if (['installed', 'refused', 'failed'].includes(r.state)) { onDone && onDone(r); return; }
      } catch (e) { if (!stop) setError(e.message); }
      timer = setTimeout(tick, 1500);
    };
    tick();
    return () => { stop = true; clearTimeout(timer); };
  }, [runId]);
  if (error) return <Problem text={error} />;
  if (!run) return <p className="af-sub">Asking the tuning script&hellip;</p>;
  const words = {
    asked: ['Waiting for the tuning script', 'blue', 'It picks up your request within a minute.'],
    running: ['The tuning script is checking it', 'blue', 'Each example is being tried against the real detectors.'],
    installed: [run.preview ? 'Checked, and nothing was installed' : 'Done. It is installed', 'ok', run.preview ? 'This was only a preview.' : 'All checks passed and the detectors have reloaded.'],
    refused: ['The checks said no', 'red', 'Nothing was installed. Here is what failed.'],
    failed: ['Something went wrong', 'red', run.error || 'Nothing was installed.'],
  }[run.state];
  return (
    <div className="af-run" aria-live="polite">
      <p><Pill tone={words[1]}>{words[0]}</Pill></p>
      <p className="af-sub">{words[2]}</p>
      <Checks checks={run.checks} />
      {run.state === 'installed' && run.preview && run.files && Object.keys(run.files).length > 0
        ? <p className="af-sub">Files it would write: {Object.keys(run.files).join(', ')}</p> : null}
    </div>
  );
}

/** A request to the ladder agent, followed until it is done. */
export function RequestStatus({ requestId, onDone }) {
  const [req, setReq] = useState(null);
  useEffect(() => {
    let stop = false;
    let timer;
    const tick = async () => {
      try {
        const { request } = await api(`/ladder/requests/${requestId}`);
        if (stop) return;
        setReq(request);
        if (request.state !== 'asked') { onDone && onDone(request); return; }
      } catch { /* try again */ }
      timer = setTimeout(tick, 2000);
    };
    tick();
    return () => { stop = true; clearTimeout(timer); };
  }, [requestId]);
  if (!req || req.state === 'asked') return <p className="af-sub" aria-live="polite">Asked. Waiting for the ladder agent to answer.</p>;
  return <p className="af-sub" aria-live="polite"><Pill tone={req.state === 'done' ? 'ok' : 'red'}>{req.state === 'done' ? 'done' : 'failed'}</Pill> {req.result}</p>;
}
