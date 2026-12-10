// The Advanced menu: the stock AdminJS table editors, with the same refusals as the seven screens.
// The refusals are decided here, on the server, so a hand-made request cannot get around them.
import { matchHasAddress, ADDRESS_REFUSAL, floorProblem, LESSON_TABLES, reasonProblem } from './lib/guard.js';

const LESSON_NAMES = new Set(Object.values(LESSON_TABLES));

/**
 * Decide whether a write to a table is allowed. Pure. `existing` is the stored row (or null),
 * `payload` the fields being written (nested, not flattened), `floorOfSampleLesson` is the floor
 * flag of the lesson a tuning_sample row belongs to.
 * Returns a plain sentence of refusal, or null.
 */
export function advancedWriteProblem({ table, action, existing, payload = {}, floorOfSampleLesson = false }) {
  if (LESSON_NAMES.has(table)) {
    const locked = floorProblem(existing);
    if (locked) return locked;
    if (action !== 'delete') {
      if (payload.floor === true && !existing?.floor) return 'A floor can only be set in the database by the people who run it, not from here.';
      if (existing && 'reason' in payload) {
        const bad = reasonProblem(payload.reason);
        if (bad) return bad;
      }
      if (matchHasAddress(payload.match ?? {})) return ADDRESS_REFUSAL;
    }
  }
  if (table === 'tuning_sample' && floorOfSampleLesson) {
    return 'This example belongs to a floor lesson, so it cannot be changed or removed here.';
  }
  return null;
}
