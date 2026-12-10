import React, { useState } from 'react';
import { Shell, useLoad, api, Pill, Btn, Row, Switch, Problem, Empty, RunStatus, Checks, clock, day, number } from './ui.jsx';

const TABS = [
  ['falco', 'Inside the servers (Falco)'], ['crowdsec', 'At the door (CrowdSec)'], ['wazuh', 'Files and sign-ins (Wazuh)'],
];
const LABELS = {
  falco: { rule: 'Rule name', proc: 'Program', parent: 'Started by', container: 'Container', user: 'User', cwd: 'Folder', cmdline: 'Command' },
  crowdsec: { path: 'Request path', path_prefix: 'Path starts with', method: 'Method (GET, POST)', status: 'Answer code (204, 200)' },
  wazuh: { parent_rule: 'Rule number', pattern: 'File path (anchored)', server: 'Server (web, data, security)' },
};

function proof(l) {
  if (l.kind === 'quiet' || l.kind === 'trust') {
    const n = l.ours + l.neighbors;
    return n >= 2 ? <Pill tone="ok">proved on {n} examples</Pill> : <Pill tone="red">needs examples</Pill>;
  }
  return <Pill tone="grey">{l.kind}</Pill>;
}

function origin(l) {
  const parts = [];
  if (l.seen_count) parts.push(`Seen ${number(l.seen_count)} times ${l.seen_period || ''}`.trim() + ' before it was quieted');
  parts.push(l.origin === 'starter' ? 'added from the starter set' : l.origin === 'manual' ? 'added by hand' : 'added from an alert');
  return parts.join(' · ');
}

function AddDialog({ detector, fields, onClose, onSaved }) {
  const [v, setV] = useState({});
  const [title, setTitle] = useState('');
  const [reason, setReason] = useState('');
  const [ours, setOurs] = useState('');
  const [neighbor, setNeighbor] = useState('');
  const [problem, setProblem] = useState('');
  const [busy, setBusy] = useState(false);
  const save = async () => {
    setBusy(true); setProblem('');
    try {
      await api('/lessons', { method: 'POST', body: { detector, title, reason, fields: v, oursLine: ours, neighborLine: neighbor } });
      onSaved();
    } catch (e) { setProblem(e.message); } finally { setBusy(false); }
  };
  return (
    <div className="af-overlay" role="dialog" aria-modal="true" aria-label="Add a lesson by hand">
      <div className="af-dialog">
        <h4>Add a lesson by hand</h4>
        <p className="af-sub flush">Make it as narrow as you can. Addresses are never allowed.</p>
        <label className="af-field"><span>What is normal, in a sentence</span><input value={title} onChange={(e) => setTitle(e.target.value)} /></label>
        {fields.map((k) => (
          <label className="af-field" key={k}><span>{LABELS[detector][k]}</span><input value={v[k] || ''} onChange={(e) => setV({ ...v, [k]: e.target.value })} /></label>
        ))}
        <label className="af-field"><span>A real line that must stay quiet</span><textarea rows={2} value={ours} onChange={(e) => setOurs(e.target.value)} /></label>
        <label className="af-field"><span>A real line that must still alert</span><textarea rows={2} value={neighbor} onChange={(e) => setNeighbor(e.target.value)} /></label>
        <label className="af-field"><span>Why is it normal?</span><input value={reason} onChange={(e) => setReason(e.target.value)} /></label>
        <Problem text={problem} />
        <div className="af-actions"><Btn onClick={save} disabled={busy}>Save the lesson</Btn><button type="button" className="af-link-btn" onClick={onClose}>Cancel</button></div>
      </div>
    </div>
  );
}

export default function Tuning() {
  const [detector, setDetector] = useState('falco');
  const { data, error, reload } = useLoad(`/lessons?detector=${detector}`);
  const [problem, setProblem] = useState('');
  const [adding, setAdding] = useState(false);
  const [runId, setRunId] = useState(null);
  const [preview, setPreview] = useState(false);
  const [history, setHistory] = useState(null);

  const flip = async (l, enabled) => {
    setProblem('');
    try { await api(`/lessons/${detector}/${l.id}`, { method: 'PATCH', body: { enabled } }); await reload(); } catch (e) { setProblem(e.message); }
  };
  const ask = async (asPreview) => {
    setProblem('');
    try { const out = await api('/runs', { method: 'POST', body: { preview: asPreview } }); setPreview(asPreview); setRunId(out.run.id); } catch (e) { setProblem(e.message); }
  };
  const showHistory = async () => setHistory(history ? null : (await api('/history')).runs);
  const last = data?.lastRun;

  return (
    <Shell active="tuning">
      <p className="af-big">Tuning</p>
      <p className="af-sub af-tabs" role="tablist">
        {TABS.map(([key, label]) => (
          <button key={key} type="button" role="tab" aria-selected={key === detector} className={key === detector ? 'on' : ''} onClick={() => setDetector(key)}>
            {label}{data ? ` · ${data.counts[key]}` : ''}
          </button>
        ))}
      </p>
      <Problem text={error || problem} />
      {data && data.pending > 0 ? (
        <div className="af-notice">
          <b>{data.lastInstalledAt ? (data.pending === 1 ? 'One lesson has changed since the last time it was applied.' : `${data.pending} lessons have changed since the last time they were applied.`) : (data.pending === 1 ? 'One lesson is waiting to be applied.' : `${data.pending} lessons are waiting to be applied.`)}</b>
          <span><Btn onClick={() => ask(false)} disabled={runId && !preview}>Apply</Btn> <Btn tone="ghost" onClick={() => ask(true)}>See the exact rule</Btn></span>
        </div>
      ) : null}
      {runId ? <div className="af-notice plain"><RunStatus runId={runId} /></div> : null}
      {data && data.lessons.length === 0 ? <Empty title="No lessons here yet.">Press This is normal on an alert, or add a lesson by hand. Each lesson keeps its reason so the next person knows why it exists.</Empty> : null}
      {data ? data.lessons.map((l) => (
        <Row key={l.id}>
          <Switch on={l.enabled} locked={l.floor} label={l.title} onChange={(on) => flip(l, on)} />
          <div className="t">
            <b>{l.title}</b>
            <span>{l.floor ? 'Cannot be switched off or quieted. This is a floor.' : origin(l)}</span>
            {l.reason && !l.floor ? <span className="why">Why: {l.reason}</span> : null}
          </div>
          {l.floor ? <Pill tone="grey">locked</Pill> : proof(l)}
        </Row>
      )) : <p className="af-sub">Loading&hellip;</p>}
      <div className="af-foot-row">
        <Btn tone="ghost" onClick={() => setAdding(true)}>Add a lesson by hand</Btn>
        <span className="af-sub flush">
          {data?.lastInstalledAt ? <>Last applied {clock(data.lastInstalledAt)}, {day(data.lastInstalledAt)}{last && last.state === 'installed' ? ', all checks passed' : ''}</> : 'Nothing has been applied yet'} ·{' '}
          <button type="button" className="af-link-btn" onClick={showHistory}>History</button>
        </span>
      </div>
      {history ? (
        <div className="af-history">
          {history.length === 0 ? <p className="af-sub">No runs yet.</p> : history.map((r) => (
            <div key={r.id} className="af-hrow"><b>{clock(r.asked_at)}, {day(r.asked_at)}</b> · {r.preview ? 'preview' : 'apply'} · {r.state} · asked by {r.asked_by}<Checks checks={r.checks} />{r.error ? <p className="af-sub">{r.error}</p> : null}</div>
          ))}
        </div>
      ) : null}
      {adding && data ? <AddDialog detector={detector} fields={data.fields[detector]} onClose={() => setAdding(false)} onSaved={() => { setAdding(false); reload(); }} /> : null}
    </Shell>
  );
}
