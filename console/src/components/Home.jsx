import React from 'react';
import { Shell, useLoad, Pill, Problem, number, ago, seconds } from './ui.jsx';

export default function Home() {
  const { data, error } = useLoad('/home', 20000);
  const c = data?.counts;
  const incident = data?.ladder?.incident;
  let headline = 'All quiet.';
  let sub = '';
  if (data) {
    if (incident) {
      headline = 'Something tripped the ladder.';
      sub = 'The ladder is holding things steady. Open the Ladder to see what it did and what you can choose.';
    } else if (c.told_day > 0) {
      headline = c.told_day === 1 ? 'One alert told you today.' : `${c.told_day} alerts told you today.`;
      sub = 'Open Alerts to see them.';
    } else if (c.blocked_month > 0) {
      sub = `Nothing needs you. ${number(c.blocked_month)} attacks were blocked this month without telling anyone.`;
    } else {
      sub = 'Nothing needs you. Nothing has been blocked this month, and nothing has been recorded that needs a look.';
    }
  }
  const drill = data?.drill;
  return (
    <Shell active="home">
      <Problem text={error} />
      {data ? (
        <>
          <p className={`af-big ${incident ? 'incident' : ''}`}>{headline}</p>
          <p className="af-sub">{sub}</p>
          <div className="af-cards">
            <div className="af-card"><h4>At the door</h4><div className="n">{number(c.door_today)}</div><small>addresses banned today · CrowdSec</small></div>
            <div className="af-card"><h4>Inside the servers</h4><div className="n">{number(c.inside_today)}</div><small>unexpected programs today · Falco</small></div>
            <div className="af-card"><h4>Files and sign-ins</h4><div className="n">{number(c.files_today)}</div><small>{c.files_told_today === 0 ? 'recorded, none told anyone' : `recorded, ${number(c.files_told_today)} told someone`} · Wazuh</small></div>
          </div>
          <div className="af-rungs">
            {data.settings.map((s) => (
              <a key={s.rung} className={`af-rung ${data.ladder.rungsOn?.[s.rung] ? 'live' : ''}`} href="/admin/pages/Ladder">
                <b>{s.rung} {s.name}</b>
                <span>{data.ladder.rungsOn?.[s.rung] ? 'on' : 'ready'} · {s.mode === 'automatic' ? 'automatic' : 'asks first'}</span>
              </a>
            ))}
          </div>
          <p className="af-sub af-foot">
            {drill
              ? <>Last recovery drill: {seconds(drill.seconds)}, {ago(drill.at, new Date(data.now))}. <Pill tone={drill.passed ? 'ok' : 'red'}>{drill.passed ? 'inside 5 minutes' : 'failed'}</Pill></>
              : <>No recovery drill has run yet. <a href="/admin/pages/Recovery">Run one</a> to learn how fast you could be back.</>}
            {data.dashboardUrl ? <>&nbsp; <a className="af-link" href={data.dashboardUrl} target="_blank" rel="noreferrer">Open the Wazuh dashboard ›</a></> : null}
          </p>
        </>
      ) : <p className="af-sub">Loading&hellip;</p>}
    </Shell>
  );
}
