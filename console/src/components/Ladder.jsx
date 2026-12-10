import React, { useState } from 'react';
import { Shell, useLoad, api, Btn, Problem, RequestStatus, clock, SERVER } from './ui.jsx';

const NAMES = { 1: 'Block', 2: 'Read-only', 3: 'Rotate', 4: 'Fail over' };
const WHAT = {
  1: 'Cuts the data server off from the network and saves evidence first.',
  2: 'The product keeps serving but cannot save. It says so.',
  3: 'Replaces every password and secret, then restarts what uses them.',
  4: 'Builds the data server again in the second location and points the product at it.',
};

export default function Ladder() {
  const { data, error, reload } = useLoad('/ladder', 15000);
  const [problem, setProblem] = useState('');
  const [reqId, setReqId] = useState(null);
  const [confirm, setConfirm] = useState(null);

  const ask = async (action, detail = {}) => {
    setProblem(''); setConfirm(null);
    try { const out = await api('/ladder/requests', { method: 'POST', body: { action, detail } }); setReqId(out.request.id); } catch (e) { setProblem(e.message); }
  };
  const setMode = async (rung, mode) => {
    setProblem('');
    try { await api(`/ladder/${rung}`, { method: 'PATCH', body: { mode } }); await reload(); } catch (e) { setProblem(e.message); }
  };

  const st = data?.state;
  const settings = data?.settings || [];
  const incident = st?.incident;

  const risky = (action, label) => (
    confirm === action
      ? <Btn tone="red" onClick={() => ask(action)}>Yes, {label.toLowerCase()}</Btn>
      : <Btn tone="red" onClick={() => setConfirm(action)}>{label}</Btn>
  );

  return (
    <Shell active="ladder">
      <Problem text={error || problem} />
      {!data ? <p className="af-sub">Loading&hellip;</p> : incident ? (
        <>
          <p className="af-big incident">{st.held ? 'Contained. Held until you release it.' : `Contained. Releases itself in ${st.minutesLeft} ${st.minutesLeft === 1 ? 'minute' : 'minutes'}.`}</p>
          <p className="af-sub">
            {st.detail?.summary || 'The ladder tripped'}{st.detail?.server ? ` on the ${SERVER[st.detail.server] || st.detail.server}` : ''} at {clock(st.tripAt)}. Evidence was saved first.
            {st.rungsOn[2] ? ' The product is up; saving is paused.' : ''}
          </p>
          <div className="af-rungs">
            {settings.map((s) => (
              <div key={s.rung} className={`af-rung ${st.rungsOn[s.rung] ? 'live' : ''}`}>
                <b>{s.rung} {s.name}</b>
                <span>{st.rungsOn[s.rung] ? `on since ${clock(st.rungsOn[s.rung])}` : s.mode === 'ask' ? 'waiting for you' : 'ready'}</span>
              </div>
            ))}
          </div>
          <p className="af-choices">
            <Btn onClick={() => ask('release')}>It was a false alarm. Release now</Btn>
            <Btn tone="ghost" onClick={() => ask('hold')}>It is real. Hold it</Btn>
            {risky('rotate', 'Rotate every credential')}
            {risky('failover', 'Fail over')}
          </p>
        </>
      ) : (
        <>
          <p className="af-big">The ladder is ready.</p>
          <p className="af-sub">Nothing has tripped. Each step can act by itself or ask you first. Change that here.</p>
          <div className="af-rungs">
            {settings.map((s) => (
              <div key={s.rung} className="af-rung">
                <b>{s.rung} {NAMES[s.rung] || s.name}</b>
                <span>{WHAT[s.rung]}</span>
                <span className="af-seg" role="group" aria-label={`${s.name} setting`}>
                  <button type="button" className={s.mode === 'automatic' ? 'on' : ''} onClick={() => setMode(s.rung, 'automatic')}>Automatic</button>
                  <button type="button" className={s.mode === 'ask' ? 'on' : ''} onClick={() => setMode(s.rung, 'ask')}>Ask first</button>
                </span>
              </div>
            ))}
          </div>
          <p className="af-choices">
            <Btn tone="ghost" onClick={() => ask('drill', { kind: 'recovery' })}>Run a drill</Btn>
            <Btn tone="ghost" onClick={() => ask('window_open', { minutes: 120 })}>Open a maintenance window (2 hours)</Btn>
          </p>
        </>
      )}
      {reqId ? <RequestStatus requestId={reqId} onDone={() => reload()} /> : null}
      {data && data.recent.length > 0 ? (
        <div className="af-history">
          <p className="af-sub">What the ladder did lately</p>
          {data.recent.map((e) => <div key={e.id} className="af-hrow">{clock(e.at)} · {e.rung === 0 ? 'the ladder' : `rung ${e.rung}`} · {e.action.replace('_', ' ')} · {e.actor}</div>)}
        </div>
      ) : null}
    </Shell>
  );
}
