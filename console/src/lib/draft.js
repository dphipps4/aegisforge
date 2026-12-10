// Turning an alert into a draft lesson, picking its neighbor, and saying it in two sentences.
// Pure functions only: no database, no network. The server feeds them rows.

import { matchHasAddress, ADDRESS_REFUSAL } from './guard.js';

const get = (obj, path) => path.split('.').reduce((o, k) => (o && typeof o === 'object' ? o[k] : undefined), obj);
const first = (...values) => values.find((v) => v !== undefined && v !== null && v !== '');
const text = (v) => (v === undefined || v === null ? undefined : String(v));
export const escapeRegex = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** The fields of an alert that a lesson can match on, in one shape per detector. */
export function fieldsOf(alert) {
  const raw = alert.raw && typeof alert.raw === 'object' ? alert.raw : {};
  if (alert.detector === 'falco') {
    const f = raw.output_fields || {};
    const tty = first(f['proc.tty'], raw.tty);
    return {
      container: text(first(f['container.name'], raw.container)),
      proc: text(first(f['proc.name'], raw.proc)),
      parent: text(first(f['proc.pname'], raw.parent)),
      user: text(first(f['user.name'], raw.user)),
      cwd: text(first(f['proc.cwd'], raw.cwd)),
      cmdline: text(first(f['proc.cmdline'], raw.cmdline)),
      tty: tty === undefined ? undefined : !(tty === 0 || tty === '0' || tty === false),
    };
  }
  if (alert.detector === 'crowdsec') {
    const status = first(get(raw, 'request.status'), raw.status, get(raw, 'meta.http_status'));
    return {
      path: text(first(get(raw, 'request.path'), raw.path, get(raw, 'meta.http_path'))),
      method: text(first(get(raw, 'request.method'), raw.method, get(raw, 'meta.http_verb'))),
      status: status === undefined ? undefined : Number(status),
      scenario: text(first(raw.scenario, alert.rule_id)),
    };
  }
  const path = first(get(raw, 'syscheck.path'), raw.file);
  const changed = first(get(raw, 'syscheck.changed_attributes'), raw.changed);
  return {
    file: text(path),
    changed: Array.isArray(changed) ? changed.map(String) : changed === undefined ? undefined : [String(changed)],
    full_log: text(first(raw.full_log, raw.message)),
    parent_rule: text(alert.rule_id),
    server: text(alert.server),
  };
}

/** The narrowest match that covers this one alert. */
export function draftMatch(alert, { widen = false } = {}) {
  const f = fieldsOf(alert);
  const drop = (o) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined));
  if (alert.detector === 'falco') {
    return drop({
      rule: alert.rule_name || alert.rule_id,
      container: f.container, proc: f.proc, parent: f.parent, user: f.user,
      cwd: f.cwd, cmdline: f.cmdline, tty: f.tty,
    });
  }
  if (alert.detector === 'crowdsec') {
    return drop({ path: f.path, method: f.method, status: f.status === undefined ? undefined : [f.status] });
  }
  const m = { parent_rule: f.parent_rule };
  if (f.file) {
    m.field = 'file';
    // Widened: every file in the same folder, so a deploy that rewrites many files is one lesson, not fourteen.
    const folder = f.file.slice(0, f.file.lastIndexOf('/') + 1);
    m.pattern = widen && folder.length > 1 ? '^' + escapeRegex(folder) : '^' + escapeRegex(f.file) + '$';
    if (f.changed && f.changed.length) m.changed = '^(?:' + f.changed.map(escapeRegex).join('|') + ')$';
  } else if (f.full_log) {
    m.field = 'full_log';
    m.pattern = '^' + escapeRegex(f.full_log) + '$';
  }
  if (f.server) m.server = f.server;
  return drop(m);
}

/** CrowdSec lessons about a request path are trust lessons: software calls them by itself. */
export function draftKindAndAction(alert) {
  if (alert.detector === 'crowdsec' && fieldsOf(alert).path) return { kind: 'trust', action: { do: 'trust' } };
  return { kind: 'quiet', action: { do: 'quiet' } };
}

/** Does this match cover this alert? Used to choose the neighbor and to explain the lesson. */
export function covers(detector, match, alert) {
  if (alert.detector !== detector) return false;
  const f = fieldsOf(alert);
  if (detector === 'falco') {
    if (match.rule !== undefined && match.rule !== (alert.rule_name || alert.rule_id) && match.rule !== alert.rule_id) return false;
    return ['container', 'proc', 'parent', 'user', 'cwd', 'cmdline', 'tty'].every((k) => match[k] === undefined || match[k] === f[k]);
  }
  if (detector === 'crowdsec') {
    if (match.path !== undefined && match.path !== f.path) return false;
    if (match.path_prefix !== undefined && !(f.path || '').startsWith(match.path_prefix)) return false;
    if (match.method !== undefined && match.method !== f.method) return false;
    if (match.status !== undefined && !match.status.includes(f.status)) return false;
    if (match.scenario !== undefined && match.scenario !== f.scenario) return false;
    return true;
  }
  if (match.parent_rule !== undefined && match.parent_rule !== f.parent_rule) return false;
  if (match.server !== undefined && match.server !== f.server) return false;
  if (match.field !== undefined) {
    const subject = match.field === 'file' ? f.file : f.full_log;
    try {
      if (subject === undefined || !new RegExp(match.pattern).test(subject)) return false;
    } catch {
      return false;
    }
  }
  if (match.changed !== undefined) {
    try {
      const re = new RegExp(match.changed);
      if (!(f.changed || []).length || !(f.changed || []).every((c) => re.test(c))) return false;
    } catch {
      return false;
    }
  }
  return true;
}

/** The most recent alert from the same detector and rule that the match does NOT cover. */
export function pickNeighbor(ours, match, candidates) {
  const sorted = [...candidates]
    .filter((a) => a.id !== ours.id && a.detector === ours.detector && a.rule_id === ours.rule_id)
    .sort((a, b) => new Date(b.at) - new Date(a.at));
  return sorted.find((a) => !covers(ours.detector, match, a)) || null;
}

const SERVER_WORDS = { web: 'the web server', data: 'the data server', security: 'the security server' };
const serverWords = (s) => SERVER_WORDS[s] || (s ? `the ${s} server` : 'any server');
const q = (s) => `"${s}"`;

/** What goes quiet, in one sentence. */
export function goesQuiet(alert, match) {
  const where = serverWords(alert.server);
  if (alert.detector === 'falco') {
    const bits = [];
    if (match.proc) bits.push(`the program ${q(match.proc)}`);
    if (match.parent) bits.push(`started by ${q(match.parent)}`);
    if (match.container) bits.push(`inside the ${q(match.container)} container`);
    if (match.user) bits.push(`as the user ${q(match.user)}`);
    if (match.cwd) bits.push(`working in ${match.cwd}`);
    if (match.cmdline) bits.push(`with the command ${q(match.cmdline)}`);
    if (match.tty === true) bits.push('at a terminal');
    if (match.tty === false) bits.push('with no terminal');
    return `This goes quiet: ${bits.length ? bits.join(', ') : 'every event from this rule'}, on ${where}.`;
  }
  if (alert.detector === 'crowdsec') {
    const bits = [];
    if (match.method) bits.push(`${match.method} requests`); else bits.push('requests');
    if (match.path) bits.push(`to ${match.path}`);
    if (match.path_prefix) bits.push(`to anything under ${match.path_prefix}`);
    if (match.status) bits.push(`that answer ${match.status.join(' or ')}`);
    return `This goes quiet: ${bits.join(' ')}. They will never earn a ban.`;
  }
  const where_ = (match.pattern || '').replace(/^\^|\$$/g, '').replace(/\\(.)/g, '$1');
  const what = match.field === 'file'
    ? (match.pattern?.endsWith('$') ? `changes to the file ${where_}` : `changes to any file in ${where_}`)
    : 'log lines that read exactly like this one';
  const only = match.changed ? `, when only ${match.changed.replace(/^\^\(\?:|\)\$$|^\^|\$$/g, '').replace(/\\(.)/g, '$1').split('|').join(' or ')} changed` : '';
  return `This goes quiet: ${what}${only}, reported by rule ${match.parent_rule} on ${where}.`;
}

const DIMENSIONS = {
  falco: [['proc', 'program'], ['parent', 'parent program'], ['container', 'container'], ['user', 'user'], ['cwd', 'folder'], ['cmdline', 'command'], ['tty', 'terminal']],
  crowdsec: [['path', 'path'], ['method', 'method'], ['status', 'answer code']],
  wazuh: [['pattern', 'file'], ['changed', 'kind of change'], ['server', 'server']],
};

const longDate = (iso) => new Date(iso).toLocaleDateString('en-US', { month: 'long', day: 'numeric', timeZone: 'UTC' });

/** What still alerts, in one sentence, naming the neighbor it was checked against. */
export function stillAlerts(alert, match, neighbor) {
  const dims = DIMENSIONS[alert.detector].filter(([k]) => match[k] !== undefined).map(([, word]) => word);
  const list = dims.length === 0 ? 'anything' : dims.length === 1 ? `a different ${dims[0]}` : `a different ${dims.slice(0, -1).join(', a different ')} or ${dims.at(-1)}`;
  const base = `This still alerts: the same rule when it sees ${list}.`;
  return neighbor ? `${base} Checked against a real example from ${longDate(neighbor.at)}.` : base;
}

export const NEEDS_NEIGHBOR =
  'There is no earlier alert from this rule that still has to alarm. Paste one real example line that must keep alerting.';

function slugify(s) {
  return String(s).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40) || 'lesson';
}

/** The title is a plain sentence a person would say. */
export function draftTitle(alert) {
  const s = String(alert.summary || alert.rule_name || alert.rule_id).trim().replace(/[.!]+$/, '');
  return `${s} is normal`;
}

/**
 * Everything the dialog shows and the server stores, from one alert and its recent siblings.
 * `siblings` are earlier alerts of the same detector and rule, newest first or in any order.
 */
export function draftLesson(alert, siblings = [], now = new Date(), options = {}) {
  const match = draftMatch(alert, options);
  const { kind, action } = draftKindAndAction(alert);
  const neighbor = pickNeighbor(alert, match, siblings);
  const same = [alert, ...siblings.filter((s) => s.id !== alert.id && s.dedupe_key === alert.dedupe_key)];
  const oldest = same.reduce((m, a) => Math.min(m, new Date(a.at).getTime()), Infinity);
  const days = Math.max(1, Math.round((now.getTime() - oldest) / 86400000));
  const problem = matchHasAddress(match) ? ADDRESS_REFUSAL : null;
  return {
    detector: alert.detector,
    title: draftTitle(alert),
    kind,
    match,
    action,
    slug: `console-${alert.detector}-${slugify(alert.rule_name || alert.rule_id)}-${String(alert.id).replace(/-/g, '').slice(0, 8)}`,
    seen_count: same.length,
    seen_period: `in ${days} ${days === 1 ? 'day' : 'days'}`,
    ours: { line: JSON.stringify(alert.raw ?? {}), expect: { quiet: true } },
    neighbor: neighbor
      ? { line: JSON.stringify(neighbor.raw ?? {}), expect: { rule: String(neighbor.rule_id), level: neighbor.level }, at: neighbor.at, alertId: neighbor.id }
      : null,
    quiet: goesQuiet(alert, match),
    still: stillAlerts(alert, match, neighbor),
    needsNeighbor: neighbor ? null : NEEDS_NEIGHBOR,
    canWiden: alert.detector === 'wazuh' && !!fieldsOf(alert).file,
    widened: !!options.widen,
    problem,
  };
}
