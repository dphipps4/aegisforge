// What the ladder is doing now, worked out from its event rows. Pure.

const ENDS = new Set(['release', 'auto_release', 'failback']);

/**
 * events: ladder_event rows, any order. settings: ladder_setting rows. now: a Date.
 * Returns {incident: false} on a quiet day, or the incident's headline facts.
 */
export function ladderState(events, settings, now = new Date()) {
  const byTime = [...events].sort((a, b) => new Date(a.at) - new Date(b.at));
  const lastIndex = (test) => byTime.reduce((found, e, i) => (test(e) ? i : found), -1);
  const lastTrip = lastIndex((e) => e.action === 'trip');
  const lastEnd = lastIndex((e) => ENDS.has(e.action));
  if (lastTrip < 0 || lastEnd > lastTrip) return { incident: false };
  const open = byTime.findIndex((e, i) => i > lastEnd && e.action === 'trip');
  const after = byTime.slice(open);
  const held = after.some((e) => e.action === 'hold');
  const tripAt = new Date(byTime[open].at);
  const rungsOn = {};
  for (const e of after) {
    if (e.rung >= 1 && ['trip', 'rotate', 'failover'].includes(e.action)) rungsOn[e.rung] = e.at;
  }
  const minutes = Math.min(30, Math.max(1, Math.min(...settings.filter((s) => s.rung <= 2).map((s) => s.release_minutes), 30)));
  const releaseAt = held ? null : new Date(tripAt.getTime() + minutes * 60000);
  const minutesLeft = releaseAt ? Math.max(0, Math.ceil((releaseAt.getTime() - now.getTime()) / 60000)) : null;
  const first = after.find((e) => e.action === 'trip');
  return {
    incident: true,
    held,
    tripAt: tripAt.toISOString(),
    rungsOn,
    minutesLeft,
    detail: first?.detail ?? {},
  };
}

/** "4 min 12 s" from seconds. */
export function duration(seconds) {
  const s = Math.round(Number(seconds));
  if (!Number.isFinite(s)) return '';
  const m = Math.floor(s / 60);
  const r = s % 60;
  if (m === 0) return `${r} s`;
  return `${m} min ${String(r).padStart(2, '0')} s`;
}

/** Channel levels in words. The database holds a number from 0 to 15. */
export const LEVEL_WORDS = [
  { level: 4, words: 'Everything noticeable' },
  { level: 7, words: 'Worth a look' },
  { level: 10, words: 'Serious' },
  { level: 12, words: 'Urgent' },
  { level: 14, words: 'Emergencies only' },
];

export function levelWords(level) {
  const exact = LEVEL_WORDS.find((l) => l.level === level);
  if (exact) return exact.words;
  const nearest = LEVEL_WORDS.reduce((best, l) => (Math.abs(l.level - level) < Math.abs(best.level - level) ? l : best));
  return nearest.words;
}
