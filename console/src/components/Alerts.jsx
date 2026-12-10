import React, { useState } from 'react';
import { Shell, useLoad, api, Pill, Btn, Row, Problem, Empty, RunStatus, clock, day, SERVER, DETECTOR } from './ui.jsx';

const STATE = { told: ['red', 'told you'], recorded: ['grey', 'recorded'], blocked: ['blue', 'blocked'] };

function NormalDialog({ alertId, onClose }) {
  const [widen, setWiden] = useState(false);
  const { data, error } = useLoad(`/alerts/${alertId}/draft${widen ? '?widen=1' : ''}`);
  const [reason, setReason] = useState('');
  const [pasted, setPasted] = useState('');
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState('');
  const [runId, setRunId] = useState(null);
  const [preview, setPreview] = useState(false);
  const [finished, setFinished] = useState(null);
  const draft = data?.draft;

  const submit = async (asPreview) => {
    setProblem('');
    if (reason.trim().length < 3) { setProblem('Say why this is normal, in a few words. The next person will read it.'); return; }
    setBusy(true);
    try {
      const out = await api('/lessons/from-alert', { method: 'POST', body: { alertId, reason, neighborLine: pasted, preview: asPreview, widen } });
      setPreview(asPreview);
      setFinished(null);
      setRunId(out.run.id);
    } catch (e) { setProblem(e.message); } finally { setBusy(false); }
  };

  return (
    <div className="af-overlay" role="dialog" aria-modal="true" aria-label="Stop alerting on this?">
      <div className="af-dialog">
        <h4>Stop alerting on this?</h4>
        <Problem text={error} />
        {draft ? (
          <>
            <p className="af-sub flush">{data.alert.summary}</p>
            <div className="af-say" data-testid="goes-quiet">{draft.quiet}</div>
            <div className="af-say plain" data-testid="still-alerts">{draft.still}</div>
            {draft.canWiden && !runId ? (
              <button type="button" className="af-link-btn left" onClick={() => setWiden(!widen)}>
                {widen ? 'Only this one file' : 'Make it cover every file in this folder'}
              </button>
            ) : null}
            {draft.needsNeighbor ? (
              <label className="af-field">
                <span>{draft.needsNeighbor}</span>
                <textarea rows={3} value={pasted} onChange={(e) => setPasted(e.target.value)} placeholder="Paste the line here" />
              </label>
            ) : null}
            <label className="af-field">
              <span>Why is it normal?</span>
              <input type="text" value={reason} onChange={(e) => setReason(e.target.value)} placeholder="For example: our deploy copies every file each time." />
            </label>
            <Problem text={draft.problem || problem} />
            {runId ? (
              <>
                <RunStatus runId={runId} onDone={setFinished} />
                {preview && finished ? <pre className="af-pre">{JSON.stringify(draft.match, null, 2)}</pre> : null}
              </>
            ) : null}
            <div className="af-actions">
              <Btn onClick={() => submit(false)} disabled={busy || !!draft.problem || (runId && !finished)}>Apply</Btn>
              <Btn tone="ghost" onClick={() => submit(true)} disabled={busy || !!draft.problem || (runId && !finished)}>See the exact rule</Btn>
              <button type="button" className="af-link-btn" onClick={onClose}>{finished ? 'Close' : 'Cancel'}</button>
            </div>
          </>
        ) : !error ? <p className="af-sub">Reading the alert&hellip;</p> : <div className="af-actions"><button type="button" className="af-link-btn" onClick={onClose}>Close</button></div>}
      </div>
    </div>
  );
}

function AlertRow({ a, onNormal }) {
  const [open, setOpen] = useState(false);
  const [tone, label] = STATE[a.state] || STATE.recorded;
  const where = SERVER[a.server] || a.server;
  const extra = a.week_count > 2 ? ` · seen ${a.week_count} times this week` : '';
  return (
    <>
      <Row>
        <Pill tone={tone}>{label}</Pill>
        <div className="t"><b>{a.summary}</b><span>{DETECTOR[a.detector]}{where ? ` · ${where}` : ''} · {clock(a.at)}, {day(a.at)}{extra}</span></div>
        {a.state !== 'blocked' ? <Btn tone={a.state === 'told' ? 'ghost' : ''} onClick={() => onNormal(a.id)}>This is normal</Btn> : null}
        <Btn tone="ghost" onClick={() => setOpen(!open)}>{open ? 'Hide' : 'Details'}</Btn>
      </Row>
      {open ? <pre className="af-pre">{JSON.stringify(a.raw, null, 2)}</pre> : null}
    </>
  );
}

export default function Alerts() {
  const [page, setPage] = useState(1);
  const [dialog, setDialog] = useState(null);
  const { data, error, reload } = useLoad(`/alerts?page=${page}`);
  return (
    <Shell active="alerts">
      <p className="af-big">Alerts</p>
      <p className="af-sub">Newest first. Twenty to a page.</p>
      <Problem text={error} />
      {data && data.alerts.length === 0 ? <Empty title="No alerts yet.">When a detector sees something, it shows up here as one plain sentence.</Empty> : null}
      {data ? data.alerts.map((a) => <AlertRow key={a.id} a={a} onNormal={setDialog} />) : null}
      {data && data.pages > 1 ? (
        <div className="af-pager">
          <Btn tone="ghost" disabled={page <= 1} onClick={() => setPage(page - 1)}>Newer</Btn>
          <span>Page {page} of {data.pages}</span>
          <Btn tone="ghost" disabled={page >= data.pages} onClick={() => setPage(page + 1)}>Older</Btn>
        </div>
      ) : null}
      {dialog ? <NormalDialog alertId={dialog} onClose={() => { setDialog(null); reload(); }} /> : null}
    </Shell>
  );
}
