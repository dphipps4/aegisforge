// A read-only AdminJS table, read through our own connection.
//
// Why it exists: @adminjs/sql finds a table's primary key through information_schema.table_constraints,
// and Postgres shows a constraint there only to a role with some right on the table other than SELECT.
// The console's role may only read alert, ladder_event and drill_result, so the adapter sees "no primary
// key" and drops them. These three tables are logs the console never writes, so a small read-only
// resource is both enough and honest.
import { BaseResource, BaseRecord, BaseProperty, flat } from 'adminjs';

const TYPES = {
  uuid: 'string', text: 'string', integer: 'number', numeric: 'number', boolean: 'boolean',
  'timestamp with time zone': 'datetime', jsonb: 'string', ARRAY: 'string',
};

export function readOnlyTable(pool, table, { schema = 'aegis', idColumn = 'id', orderBy = 'at' } = {}) {
  class Prop extends BaseProperty {
    constructor(name, dataType, position) {
      super({ path: name, type: TYPES[dataType] || 'string', isId: name === idColumn, position });
    }
    isEditable() { return false; }
    isRequired() { return false; }
  }
  const flatten = (row) => Object.fromEntries(Object.entries(row).map(([k, v]) => [k, v !== null && typeof v === 'object' && !(v instanceof Date) ? JSON.stringify(v) : v]));

  return class ReadOnlyTable extends BaseResource {
    static isAdapterFor(raw) { return raw?.table === table; }
    constructor() { super({ table }); this._props = []; }
    async load() {
      const { rows } = await pool.query(
        'SELECT column_name, data_type FROM information_schema.columns WHERE table_schema = $1 AND table_name = $2 ORDER BY ordinal_position', [schema, table]);
      this._props = rows.map((r, i) => new Prop(r.column_name, r.data_type, i));
      return this;
    }
    databaseName() { return schema; }
    databaseType() { return 'postgres'; }
    id() { return table; }
    properties() { return this._props; }
    property(path) { return this._props.find((p) => p.path() === path) ?? null; }
    async count() { return (await pool.query(`SELECT count(*)::int AS n FROM ${schema}.${table}`)).rows[0].n; }
    async find(_filter, { limit = 20, offset = 0, sort = {} } = {}) {
      const by = this._props.some((p) => p.path() === sort.sortBy) ? sort.sortBy : orderBy;
      const dir = String(sort.direction).toLowerCase() === 'asc' ? 'ASC' : 'DESC';
      const { rows } = await pool.query(`SELECT * FROM ${schema}.${table} ORDER BY ${by} ${dir} LIMIT $1 OFFSET $2`, [limit, offset]);
      return rows.map((r) => new BaseRecord(flatten(r), this));
    }
    async findOne(id) {
      const { rows } = await pool.query(`SELECT * FROM ${schema}.${table} WHERE ${idColumn} = $1`, [id]);
      return rows[0] ? new BaseRecord(flatten(rows[0]), this) : null;
    }
    async findMany(ids) {
      const { rows } = await pool.query(`SELECT * FROM ${schema}.${table} WHERE ${idColumn} = ANY($1::uuid[])`, [ids]);
      return rows.map((r) => new BaseRecord(flatten(r), this));
    }
  };
}

/**
 * @adminjs/sql 2.2 writes the form's flattened keys ("match.proc") straight into the insert, which
 * Postgres rejects for a jsonb column. This subclass nests them again before the adapter writes.
 */
export function nestedWrites(BaseClass) {
  const nest = (params) => flat.unflatten(Object.fromEntries(Object.entries(params).filter(([, v]) => v !== undefined)));
  return class extends BaseClass {
    create(params) { return super.create(nest(params)); }
    update(id, params) { return super.update(id, nest(params)); }
  };
}
