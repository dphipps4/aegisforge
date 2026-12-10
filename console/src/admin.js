// AdminJS: the seven custom pages, and the Advanced menu of stock table editors.
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomUUID } from 'node:crypto';
import AdminJS, { ComponentLoader, ValidationError, flat } from 'adminjs';
import AdminJSExpress from '@adminjs/express';
import { Adapter, Database, Resource } from '@adminjs/sql';
import { advancedWriteProblem } from './advanced.js';
import { LESSON_TABLES } from './lib/guard.js';
import { databaseUrlWithPassword } from './config.js';
import { readOnlyTable, nestedWrites } from './readonly.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const comp = (name) => path.join(here, 'components', name);

AdminJS.registerAdapter({ Database, Resource });

export const PAGES = [
  ['Alerts', 'Alerts'], ['Tuning', 'Tuning'], ['Ladder', 'Ladder'], ['Recovery', 'Recovery'], ['Channels', 'Channels'],
];

const ADVANCED = { name: 'Advanced', icon: 'Settings' };

export async function createAdmin({ config, pool }) {
  const componentLoader = new ComponentLoader();
  const C = {
    Home: componentLoader.add('Home', comp('Home.jsx')),
    Alerts: componentLoader.add('Alerts', comp('Alerts.jsx')),
    Tuning: componentLoader.add('Tuning', comp('Tuning.jsx')),
    Ladder: componentLoader.add('Ladder', comp('Ladder.jsx')),
    Recovery: componentLoader.add('Recovery', comp('Recovery.jsx')),
    Channels: componentLoader.add('Channels', comp('Channels.jsx')),
  };

  // The adapter logs one error for each table whose key it cannot see (see readonly.js); say it once, below.
  const realError = console.error;
  console.error = (...args) => { if (!String(args[0]?.message ?? args[0]).includes('has no primary key')) realError(...args); };
  const db = await new Adapter('postgresql', {
    connectionString: databaseUrlWithPassword(config),
    database: new URL(config.databaseUrl).pathname.slice(1) || 'postgres',
    schema: config.databaseSchema,
  }).init().finally(() => { console.error = realError; });

  const actor = (context) => context.currentAdmin?.email || 'unknown';
  const log = (what, target, who, detail = {}) =>
    pool.query('INSERT INTO aegis.change_log (actor, what, target, detail) VALUES ($1, $2, $3, $4)', [who, what, target, JSON.stringify(detail)]);
  const refuse = (message) => { throw new ValidationError({ base: { message } }, { message }); };
  const unflat = (payload) => flat.unflatten(payload ?? {});

  const readOnly = (extra = {}) => ({
    new: { isAccessible: false }, edit: { isAccessible: false }, delete: { isAccessible: false }, bulkDelete: { isAccessible: false }, ...extra,
  });

  // Rows a write would touch, loaded fresh from the database.
  const rowsOf = async (table, request) => {
    const ids = [request.params?.recordId, ...(request.query?.recordIds ? String(request.query.recordIds).split(',') : [])].filter(Boolean);
    if (!ids.length) return [];
    return (await pool.query(`SELECT * FROM aegis.${table} WHERE id = ANY($1::uuid[])`, [ids])).rows;
  };

  const guarded = (table, kind) => {
    const before = (action) => async (request, context) => {
      const writing = action === 'delete' || action === 'bulkDelete' || request.method === 'post';
      if (!writing) return request;
      const payload = unflat(request.payload);
      const existing = action === 'new' ? [null] : await rowsOf(table, request);
      if (action !== 'new' && existing.length === 0 && action !== 'bulkDelete') refuse('That row is gone.');
      for (const row of existing) {
        let floorOfSampleLesson = false;
        if (table === 'tuning_sample') {
          const sample = row;
          const t = sample ? LESSON_TABLES[sample.detector] : LESSON_TABLES[payload.detector];
          const lessonId = sample?.tuning_id ?? payload.tuning_id;
          if (t && lessonId) floorOfSampleLesson = (await pool.query(`SELECT floor FROM aegis.${t} WHERE id = $1`, [lessonId])).rows[0]?.floor === true;
        }
        const problem = advancedWriteProblem({ table, action: action === 'bulkDelete' ? 'delete' : action, existing: row, payload, floorOfSampleLesson });
        if (problem) refuse(problem);
      }
      if (action === 'new') {
        request.payload = { ...request.payload, id: randomUUID() };
        if (kind === 'lesson') request.payload.created_by = actor(context);
        if (table === 'operator') {
          request.payload.email = String(request.payload.email || '').trim().toLowerCase();
          request.payload.added_by = actor(context);
        }
        for (const k of ['created_at', 'updated_at', 'added_at']) if (!request.payload[k]) delete request.payload[k];
      }
      if (action === 'edit' && kind === 'lesson') request.payload = { ...request.payload, updated_at: new Date().toISOString() };
      return request;
    };
    const after = (action) => async (response, request, context) => {
      if (request.method === 'post' || action.startsWith('delete') || action === 'bulkDelete') {
        await log(`advanced: ${action}`, table, actor(context), { record: request.params?.recordId ?? null });
      }
      return response;
    };
    return {
      new: { before: before('new'), after: after('new') },
      edit: { before: before('edit'), after: after('edit'), isAccessible: ({ record }) => !(record?.params?.floor === true || record?.params?.floor === 'true') },
      delete: { before: before('delete'), after: after('delete'), isAccessible: ({ record }) => !(record?.params?.floor === true || record?.params?.floor === 'true') },
      bulkDelete: { before: before('bulkDelete'), after: after('bulkDelete') },
    };
  };

  const Writable = nestedWrites(Resource);
  const resource = (table, options) => ({ resource: new Writable(db.table(table)), options: { navigation: ADVANCED, ...options } });
  const lesson = (table) => resource(table, {
    properties: { id: { isVisible: { list: false, show: true, edit: false, filter: false } } },
    listProperties: ['title', 'kind', 'enabled', 'floor', 'origin', 'created_by'],
    actions: guarded(table, 'lesson'),
  });

  const resources = [
    lesson('falco_tuning'), lesson('crowdsec_tuning'), lesson('wazuh_tuning'),
    resource('tuning_sample', { actions: guarded('tuning_sample', 'sample'), listProperties: ['detector', 'kind', 'note', 'created_at'] }),
    resource('operator', { actions: { ...guarded('operator', 'operator'), edit: { isAccessible: false } } }),
    resource('channel', { actions: readOnly({ edit: {} }) }),
    resource('ladder_setting', { actions: readOnly({ edit: {} }) }),
    { resource: await new (readOnlyTable(pool, 'alert'))().load(), options: { navigation: ADVANCED, actions: readOnly(), listProperties: ['at', 'detector', 'rule_id', 'server', 'level', 'summary', 'state'] } },
    resource('tuning_run', { actions: readOnly(), listProperties: ['asked_at', 'asked_by', 'state', 'preview', 'finished_at'] }),
    { resource: await new (readOnlyTable(pool, 'ladder_event'))().load(), options: { navigation: ADVANCED, actions: readOnly() } },
    resource('ladder_request', { actions: readOnly() }),
    { resource: await new (readOnlyTable(pool, 'drill_result'))().load(), options: { navigation: ADVANCED, actions: readOnly() } },
    resource('change_log', { actions: readOnly(), listProperties: ['at', 'actor', 'what', 'target'] }),
  ];

  const admin = new AdminJS({
    rootPath: '/admin',
    componentLoader,
    dashboard: { component: C.Home },
    pages: Object.fromEntries(PAGES.map(([name, key]) => [name, { component: C[key], icon: 'Circle' }])),
    resources,
    assets: { styles: ['/static/console.css'], scripts: [] },
    locale: {
      language: 'en',
      translations: { en: { components: { Login: {} }, labels: { navigation: 'Menu', dashboard: 'Home' } } },
    },
    branding: {
      companyName: 'AegisForge',
      logo: '/static/logo.svg',
      favicon: '/static/logo.svg',
      withMadeWithLove: false,
      theme: {
        colors: {
          primary100: '#0a60ff', primary80: '#0b3f9e', primary60: '#3d82ff', primary40: '#b9c6d8', primary20: '#eef4fd',
          accent: '#0a60ff', love: '#c62828', bg: '#ffffff', container: '#ffffff', border: '#d0dbea', filterBg: '#eef4fd',
          sidebar: '#ffffff', hoverBg: '#eef4fd', text: '#0f2a4a', grey100: '#0f2a4a', grey80: '#5b6878', grey60: '#8da1bd',
          grey40: '#d0dbea', grey20: '#eef4fd', white: '#ffffff', errorDark: '#c62828', successDark: '#0b6b3a',
        },
        font: 'Geist',
      },
    },
    env: { dashboardUrl: config.wazuhDashboardUrl },
  });

  // Production bundles the page components once, here. Anywhere else they are bundled now and rebuilt when a file changes.
  if (config.nodeEnv === 'production') await admin.initialize();
  else await admin.watch();
  // The sign-in is ours, in front of AdminJS; hand AdminJS the signed-in address as its current admin.
  const router = AdminJSExpress.buildRouter(admin, undefined, undefined);
  const router2 = (await import('express')).default.Router();
  router2.use((req, _res, next) => {
    req.session = { adminUser: { email: req.operator, title: req.operator } };
    next();
  });
  router2.use(router);
  return { admin, router: router2 };
}
