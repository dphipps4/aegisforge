import React, { useState } from 'react';
import { Shell, useLoad, api, Pill, Btn, Row, Switch, Problem, RequestStatus, ago } from './ui.jsx';

const INFO = {
  ntfy: ['Phone push (ntfy)', 'Everything at or above the level you pick · runs on your own security server'],
  slack: ['Slack', 'Everything at or above the level you pick, plus a weekly summary'],
  betterstack: ['Phone call (Better Stack)', 'Only when the ladder trips · also watches the site from outside'],
  email: ['Email', 'Needs a mail server whose password is kept in Vault'],
};
const LEVELS = [[4, 'Everything noticeable'], [7, 'Worth a look'], [10, 'Serious'], [12, 'Urgent'], [14, 'Emergencies only']];

function Channel({ c, onChange, now }) {
  const [problem, setProblem] = useState('');
  const [reqId, setReqId] = useState(null);
  const [name, desc] = INFO[c.name];
  const patch = async (body) => {
    setProblem('');
    try { await api(`/channels/${c.name}`, { method: 'PATCH', body }); await onChange(); } catch (e) { setProblem(e.message); }
  };
  const test = async () => {
    setProblem('');
    try { const out = await api(`/channels/${c.name}/test`, { method: 'POST', body: {} }); setReqId(out.request.id); } catch (e) { setProblem(e.message); }
  };
  const tested = c.last_test_at
    ? <Pill tone={c.last_test_ok ? 'ok' : 'red'}>{c.last_test_ok ? 'test delivered' : 'test failed'} {ago(c.last_test_at, now)}</Pill>
    : <Pill tone="grey">never tested</Pill>;
  const levelValue = LEVELS.some(([v]) => v === c.min_level) ? c.min_level : LEVELS.reduce((b, l) => (Math.abs(l[0] - c.min_level) < Math.abs(b[0] - c.min_level) ? l : b))[0];
  return (
    <>
      <Row>
        <Switch on={c.enabled} label={name} onChange={(on) => patch({ enabled: on })} />
        <div className="t">
          <b>{name}</b>
          <span>{c.enabled ? desc : `Off · ${desc}`}</span>
          {c.enabled && c.name !== 'betterstack' ? (
            <span className="af-level">
              Tells you about
              {(
                <select aria-label={`${name} level`} value={levelValue} onChange={(e) => patch({ min_level: Number(e.target.value) })}>
                  {LEVELS.map(([v, w]) => <option key={v} value={v}>{w}</option>)}
                </select>
              )}
              <label className="af-check"><input type="checkbox" checked={c.ladder_only} onChange={(e) => patch({ ladder_only: e.target.checked })} /> only when the ladder trips</label>
            </span>
          ) : null}
          <span className="af-vault">Its secret lives in Vault at {c.vault_path}. The console never sees it.</span>
        </div>
        {c.enabled ? tested : null}
        {c.enabled ? <Btn tone="ghost" onClick={test}>Send a test</Btn> : null}
      </Row>
      <Problem text={problem} />
      {reqId ? <RequestStatus requestId={reqId} onDone={onChange} /> : null}
    </>
  );
}

export default function Channels() {
  const { data, error, reload } = useLoad('/channels');
  return (
    <Shell active="channels">
      <p className="af-big">Where alerts go</p>
      <p className="af-sub">Each one works by itself. If one is down the others still deliver. If Slack and Better Stack are both on, an incident shows up in Slack twice.</p>
      <Problem text={error} />
      {data ? data.channels.map((c) => <Channel key={c.name} c={c} onChange={reload} now={new Date()} />) : <p className="af-sub">Loading&hellip;</p>}
    </Shell>
  );
}
