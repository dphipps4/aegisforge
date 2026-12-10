import React, { useState } from 'react';
import { Shell, useLoad, api, Pill, Btn, Row, Problem, Empty, RequestStatus, day, ago, seconds } from './ui.jsx';

const stageLine = (stages, note) => {
  const parts = (stages || []).map((s) => `${s.name} ${seconds(s.seconds)}`);
  if (note) parts.push(note);
  return parts.join(' · ');
};

export default function Recovery() {
  const { data, error, reload } = useLoad('/recovery');
  const [reqId, setReqId] = useState(null);
  const [problem, setProblem] = useState('');
  const run = async () => {
    setProblem('');
    try { const out = await api('/ladder/requests', { method: 'POST', body: { action: 'drill', detail: { kind: 'recovery' } } }); setReqId(out.request.id); } catch (e) { setProblem(e.message); }
  };
  const now = data ? new Date(data.now) : new Date();
  const latest = data?.drills[0];
  return (
    <Shell active="recovery">
      <Problem text={error || problem} />
      {!data ? <p className="af-sub">Loading&hellip;</p> : !latest ? (
        <>
          <Empty title="No recovery drill has run yet.">A drill destroys the data server's copy and rebuilds it in the second location, with a stopwatch. Until one has run, any promise about recovery time is a guess.</Empty>
          <p><Btn onClick={run}>Run a drill now</Btn></p>
        </>
      ) : (
        <>
          <p className="af-big">{latest.passed ? `You can be back in ${seconds(latest.seconds)}.` : `The last drill failed at ${seconds(latest.seconds)}.`}</p>
          <p className="af-sub">Measured {ago(latest.at, now)} by destroying the data server's copy and rebuilding it in the second location. {latest.passed ? 'You would lose at most the last 5 minutes of data.' : 'It must finish inside 5 minutes to pass.'}</p>
          {data.drills.map((d) => (
            <Row key={d.id}>
              <Pill tone={d.passed ? 'ok' : 'red'}>{d.passed ? 'passed' : 'failed'}</Pill>
              <div className="t"><b>{day(d.at)} · {seconds(d.seconds)}</b><span>{stageLine(d.stages, d.note)}</span></div>
            </Row>
          ))}
          <div className="af-foot-row"><Btn tone="ghost" onClick={run}>Run a drill now</Btn></div>
        </>
      )}
      {reqId ? <RequestStatus requestId={reqId} onDone={() => reload()} /> : null}
    </Shell>
  );
}
