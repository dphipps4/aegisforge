// Pure checks the console applies on the server, whatever the browser did.

const IPV4 = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?(?![\d.]*\d)/;
const ADDRESS_KEYS = /^(?:ip|ips|src_ip|source_ip|srcip|dst_ip|cidr|range|network|address|addr|host_ip|remote_ip|client_ip)$/i;

function looksLikeIPv6(token) {
  if (!/^[0-9a-f:]+(?:\/\d{1,3})?$/i.test(token)) return false;
  const bare = token.split('/')[0];
  const colons = (bare.match(/:/g) || []).length;
  if (colons < 2) return false;
  if (bare.includes('::')) return /[0-9a-f]/i.test(bare) || bare === '::';
  return colons === 7;
}

/** True when the text holds an IPv4 address or range, or an IPv6 address. */
export function textHasAddress(text) {
  if (typeof text !== 'string' || text === '') return false;
  if (IPV4.test(text)) return true;
  return text.split(/[\s"'=,;()[\]{}<>]+/).some((token) => looksLikeIPv6(token.replace(/^\[|\]$/g, '')));
}

/** True when any key or string value, however deep, names an address or a range. */
export function matchHasAddress(value, key = '') {
  if (key && ADDRESS_KEYS.test(key)) return true;
  if (typeof value === 'string') return textHasAddress(value);
  if (Array.isArray(value)) return value.some((item) => matchHasAddress(item));
  if (value && typeof value === 'object') {
    return Object.entries(value).some(([k, v]) => matchHasAddress(v, k));
  }
  return false;
}

export const ADDRESS_REFUSAL =
  'A lesson cannot name an address or a range of addresses. Addresses change; a lesson that quiets one would quiet whoever holds it next.';

export const FLOOR_REFUSAL =
  'This lesson is a floor. It keeps the product safe, so it cannot be changed, switched off or deleted here.';

/** The reason is required and must say something. */
export function reasonProblem(reason) {
  if (typeof reason !== 'string' || reason.trim().length < 3) {
    return 'Say why this is normal, in a few words. The next person will read it.';
  }
  if (reason.length > 1000) return 'The reason is too long. A sentence or two is enough.';
  return null;
}

/** Floors cannot be edited, switched, or deleted. Returns the refusal text, or null. */
export function floorProblem(lesson) {
  return lesson && lesson.floor === true ? FLOOR_REFUSAL : null;
}

export const DETECTORS = ['falco', 'crowdsec', 'wazuh'];
export const LESSON_TABLES = { falco: 'falco_tuning', crowdsec: 'crowdsec_tuning', wazuh: 'wazuh_tuning' };

export function tableFor(detector) {
  return Object.hasOwn(LESSON_TABLES, detector) ? LESSON_TABLES[detector] : null;
}

/** The only people who may enter: the address Google proved, in the allow-list. */
export function decideEntry({ email, emailVerified, allowedDomain, isOperator }) {
  const address = typeof email === 'string' ? email.trim().toLowerCase() : '';
  if (!address) return { ok: false, why: 'Google did not give us an address.' };
  if (emailVerified === false) return { ok: false, why: 'Google says this address is not verified.' };
  if (allowedDomain && !address.endsWith('@' + allowedDomain.toLowerCase())) {
    return { ok: false, why: 'This address is not in the allowed domain.' };
  }
  if (!isOperator) return { ok: false, why: 'This address is not on the list of people who may enter.' };
  return { ok: true, email: address };
}

/** The development sign-in is allowed only off production and only on the loopback address. */
export function devLoginAllowed({ flag, nodeEnv, host }) {
  return flag === '1' && nodeEnv !== 'production' && host === '127.0.0.1';
}
