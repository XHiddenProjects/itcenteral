/* Workflows: automated (schedule, event) and manual (button, approval steps) sequences */
(() => {
'use strict';
const { esc, api, badge, fmt, table, card, btn, field, $, $$ } = OD;
let META = null, DEVS = [], WF = null;  // WF: the workflow being edited { id, name, ..., steps }

const STATUS = { running: 'info', waiting: 'medium', done: 'ok', failed: 'critical', rejected: 'high', cancelled: 'unknown' };
const DNAMES = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
const trig = w => w.trigger === 'schedule' ? (w.schedule_time ? `At ${esc(w.schedule_time)}` : `Every ${w.schedule_minutes >= 1440 && w.schedule_minutes % 1440 === 0 ? w.schedule_minutes / 1440 + ' d' : w.schedule_minutes >= 60 && w.schedule_minutes % 60 === 0 ? w.schedule_minutes / 60 + ' h' : w.schedule_minutes + ' min'}`) + (w.schedule_days ? ' on ' + w.schedule_days.split(',').map(d => DNAMES[+d]).join(', ') : '') : w.trigger === 'event' ? `When ${esc(w.event)}` : 'By hand';

OD.routes.workflows = { title: 'Workflows', crumb: 'Automation', live: true,
  async render(el, args) { stopPoll(); if (args && args[0] === 'run' && args[1]) return paintRun(el, +args[1]); await paint(el); },
  async live(el, args) { if (args && args[0] === 'run') return; await paint(); } };

/* ---------- GitHub-Actions-style pieces ---------- */
const GL = { success: ['✓', 'ok', 'Succeeded'], failure: ['✕', 'bad', 'Failed'], running: ['', 'run', 'Running'], waiting: ['❙❙', 'wait', 'Waiting'], pending: ['○', 'idle', 'Queued'], skipped: ['⤼', 'idle', 'Skipped'], cancelled: ['⊘', 'idle', 'Cancelled'] };
const RUN2STEP = { done: 'success', failed: 'failure', rejected: 'failure', cancelled: 'cancelled', running: 'running', waiting: 'waiting' };
const gl = st => { const g = GL[st] || GL.pending; return `<span class="wf-ic ${g[1]}" role="img" aria-label="${g[2]}">${st === 'running' ? '<span class="spin"></span>' : g[0]}</span>`; };
const dur = (a, b) => { if (!a) return ''; const t = Math.max(0, Math.round((b || Date.now() / 1000) - a)); return t < 60 ? t + 's' : t < 3600 ? Math.floor(t / 60) + 'm ' + (t % 60) + 's' : Math.floor(t / 3600) + 'h ' + Math.floor(t % 3600 / 60) + 'm'; };
const J = v => { try { return JSON.parse(v || '[]'); } catch (e) { return []; } };
const pipe = r => `<span class="wf-pipe" aria-hidden="true">${J(r.steps_state).map(x => `<i class="${(GL[x.status] || GL.pending)[1]}" title="${esc(x.name)}: ${(GL[x.status] || GL.pending)[2]}"></i>`).join('')}</span>`;
const who = r => r.trigger === 'schedule' ? 'schedule' : String(r.trigger || '').startsWith('event:') ? 'event ' + r.trigger.slice(6) : r.started_by;
let pollT = null, FILTER = { wf: 0, st: 'all' };
const stopPoll = () => { clearTimeout(pollT); pollT = null; };

async function paint(el = $('#view')) {
  const [wfs, runs] = await Promise.all([api('/workflows'), api('/workflows/runs' + (FILTER.wf ? '?workflow_id=' + FILTER.wf : ''))]);
  const waiting = runs.filter(r => r.status === 'waiting' && r.waiting_for && !/^Waiting \d+ minutes$/.test(r.waiting_for));
  const shown = runs.filter(r => FILTER.st === 'all' || (FILTER.st === 'active' ? ['running', 'waiting'].includes(r.status) : FILTER.st === 'success' ? r.status === 'done' : ['failed', 'rejected', 'cancelled'].includes(r.status)));
  const finished = runs.filter(r => !['running', 'waiting'].includes(r.status)).length;
  const keep = $('#wf-runs-box') ? $('#wf-runs-box').scrollTop : 0;
  el.innerHTML = `<div class="toolbar"><span class="grow"></span>${OD.can('admin') ? btn('New workflow', 'wf-new', { icon: 'plus', cls: 'primary' }) : ''}</div>
  <p class="hint">A workflow is a list of steps. Start it by hand, on a schedule, or when something happens (a device goes offline, a critical finding appears…). Add an approval step to make a person confirm before it carries on.</p>
  ${waiting.length ? card('Waiting for you', table([{ h: 'Workflow', f: r => `<b>${esc(r.workflow_name)}</b>` }, { h: 'Question', f: r => esc(r.waiting_for) }, { h: 'Started', f: r => fmt.ago(r.started) },
    { h: '', cls: 'right nowrap', f: r => btn('Open', 'wf-open', { id: r.id, cls: 'sm' }) + ' ' + btn('Approve', 'wf-approve', { id: r.id, cls: 'sm primary' }) + ' ' + btn('Reject', 'wf-reject', { id: r.id, cls: 'sm' }) }], waiting)) : ''}
  <div class="card mt">${table([{ h: 'Workflow', f: w => `<b>${esc(w.name)}</b><div class="muted">${esc(w.description || '')}</div>` }, { h: 'Starts', f: trig }, { h: 'Steps', f: w => w.steps.length },
    { h: 'State', f: w => w.enabled ? badge('on', 'ok') : badge('paused', 'unknown') }, { h: 'Last run', f: w => w.last ? gl(RUN2STEP[w.last.status]) + ' <span class="muted">' + fmt.ago(w.last.started) + '</span>' : '<span class="muted">never</span>' },
    { h: '', cls: 'right nowrap', f: w => btn('Run', 'wf-run', { id: w.id, cls: 'sm primary' }) + ' ' + btn('Runs', 'wf-filter', { id: w.id, cls: 'sm' }) + ' ' + (OD.can('admin') ? btn('Edit', 'wf-edit', { id: w.id, cls: 'sm' }) + ' ' + btn(w.enabled ? 'Pause' : 'Resume', 'wf-toggle', { id: w.id, cls: 'sm' }) + ' ' + btn('', 'wf-del', { id: w.id, cls: 'sm danger', icon: 'trash', extra: 'aria-label="Delete"' }) : '') }], wfs, { empty: 'No workflows yet' })}</div>
  <div class="card mt wf-card"><div class="toolbar wf-bar"><h3 style="margin:0">Workflow runs</h3><span class="grow"></span>
    <select data-change="wf-pick" aria-label="Workflow">${[[0, 'All workflows'], ...wfs.map(w => [w.id, w.name])].map(([v, l]) => `<option value="${v}" ${v === FILTER.wf ? 'selected' : ''}>${esc(l)}</option>`).join('')}</select>
    <div class="seg" role="group" aria-label="Status">${[['all', 'All'], ['active', 'Active'], ['success', 'Succeeded'], ['bad', 'Failed']].map(([v, l]) => `<button type="button" class="${FILTER.st === v ? 'on' : ''}" data-act="wf-st" data-id="${v}">${l}</button>`).join('')}</div>
    ${OD.can('admin') ? btn('Clear finished runs', 'wf-clear', { cls: 'sm danger', extra: finished ? '' : 'disabled' }) : ''}</div>
    <div class="wf-runs" id="wf-runs-box">${shown.length ? shown.map(r => `<div class="wf-run" data-act="wf-open" data-id="${r.id}" tabindex="0" role="button" aria-label="Open run ${r.id}">${gl(RUN2STEP[r.status])}
      <div class="wf-main"><b>${esc(r.workflow_name)}</b> <span class="muted">#${r.id}</span><div class="muted">${r.status === 'waiting' && r.waiting_for ? esc(r.waiting_for) + ' · ' : ''}Triggered by ${esc(who(r))} · ${fmt.ago(r.started)}</div></div>
      ${pipe(r)}<span class="wf-dur muted">${dur(r.started, r.finished)}</span></div>`).join('') : '<div class="empty">No runs to show</div>'}</div></div>`;
  const box = $('#wf-runs-box'); if (box) box.scrollTop = keep;
  el._wfs = wfs;
}

/* a single run: steps on the left, the selected step's log on the right, updating while it runs */
let SEL = null;
async function paintRun(el, rid, first = true) {
  let r; try { r = await api('/workflows/runs/' + rid); } catch (e) { el.innerHTML = `<div class="banner warn">${esc(e.message)}</div><p><a href="/workflows" data-act="wf-back">← All runs</a></p>`; return; }
  const st = J(r.steps_state), active = ['running', 'waiting'].includes(r.status), me = OD.me || {};
  if (first) SEL = (st.find(x => ['running', 'waiting', 'failure'].includes(x.status)) || st[st.length - 1] || {}).i ?? 'all';
  const cur = SEL === 'all' ? null : st.find(x => x.i === SEL);
  const logHtml = cur ? (cur.log || []).join('\n') : (r.log || '');
  const prev = $('#wf-log');
  const stick = !prev || prev.scrollHeight - prev.scrollTop - prev.clientHeight < 40;
  el.innerHTML = `<p><a href="/workflows" data-act="wf-back">← All workflow runs</a></p>
  <div class="card wf-run-head">${gl(RUN2STEP[r.status])}<div class="wf-main"><h2 style="margin:0">${esc(r.workflow_name)} <span class="muted">#${r.id}</span></h2>
    <div class="muted">${badge(({ done: 'succeeded', failed: 'failed', rejected: 'rejected', cancelled: 'cancelled', running: 'running', waiting: 'waiting' })[r.status] || r.status, STATUS[r.status])} Triggered by ${esc(who(r))} · ${fmt.date(r.started)} · <span id="wf-total">${dur(r.started, r.finished)}</span></div></div>
    <div class="gap">${r.status === 'waiting' && r.waiting_for && !/^Waiting \d+ minutes$/.test(r.waiting_for) ? btn('Approve', 'wf-approve', { id: r.id, cls: 'primary' }) + btn('Reject', 'wf-reject', { id: r.id }) : ''}
      ${active ? btn('Cancel run', 'wf-cancel', { id: r.id, cls: 'danger' }) : btn('Re-run', 'wf-rerun', { id: r.id, cls: 'primary' }) + (OD.can('admin') ? btn('', 'wf-delrun', { id: r.id, icon: 'trash', cls: 'danger', extra: 'aria-label="Delete this run"' }) : '')}</div></div>
  ${r.status === 'waiting' && r.waiting_for ? `<div class="banner warn">${OD.icon('alert')}<div>${esc(r.waiting_for)}</div></div>` : ''}
  <div class="wf-view mt"><nav class="card wf-steps" aria-label="Steps">
    <button type="button" class="wf-st ${SEL === 'all' ? 'sel' : ''}" data-act="wf-sel" data-id="all"><span class="wf-ic idle">≡</span><span class="grow">Full log</span></button>
    ${st.map(x => `<button type="button" class="wf-st ${SEL === x.i ? 'sel' : ''}" data-act="wf-sel" data-id="${x.i}">${gl(x.status)}<span class="grow">${x.i + 1}. ${esc(x.name)}</span><span class="muted wf-d" data-s="${x.started || ''}" data-f="${x.finished || ''}">${x.started ? dur(x.started, x.finished) : ''}</span></button>`).join('')}</nav>
  <div class="card wf-logbox"><div class="wf-loghead"><b>${cur ? esc(cur.name) : 'Full log'}</b> ${cur ? `<span class="muted">${(GL[cur.status] || GL.pending)[2]}</span>` : ''}</div>
    <pre class="wf-log" id="wf-log" tabindex="0" data-no-i18n>${esc(logHtml.trim() || (cur && cur.status === 'pending' ? 'Waiting for earlier steps…' : cur && cur.status === 'running' ? 'Running…' : 'No output.'))}</pre></div></div>`;
  const lg = $('#wf-log'); if (lg) { if (stick || first) lg.scrollTop = lg.scrollHeight; else if (prev) lg.scrollTop = prev.scrollTop; }
  stopPoll();
  if (active) { const my = OD.renderId; pollT = setTimeout(() => { if (my === OD.renderId && location.pathname.includes('/workflows/run/') && !document.querySelector('.overlay')) paintRun($('#view'), rid, false); else if (my === OD.renderId) { stopPoll(); pollT = setTimeout(() => paintRun($('#view'), rid, false), 1500); } }, 1500); }
}

/* ---------- editor ---------- */
const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
const blank = () => ({ name: '', description: '', trigger: 'manual', schedule_minutes: 60, schedule_days: [], schedule_time: '', event: '', enabled: true, steps: [{ type: 'notify', message: '' }] });
const newStep = t => ({ action: { type: 'action', action: META.actions[0].id, params: {}, targets: { type: 'devices', ids: [] }, on_error: 'stop' }, scan: { type: 'scan', mode: 'inventory', targets: { type: 'devices', ids: [] }, on_error: 'stop' },
  ticket: { type: 'ticket', title: '', body: '', priority: 'normal', on_error: 'stop' }, notify: { type: 'notify', message: '' }, wait: { type: 'wait', minutes: 10 }, approval: { type: 'approval', message: 'Please approve', timeout_hours: 24, different_person: false } }[t]);
const sel = (name, val, opts, extra = '') => `<select data-k="${name}" ${extra}>${opts.map(([v, l]) => `<option value="${esc(v)}" ${String(v) === String(val) ? 'selected' : ''}>${esc(l)}</option>`).join('')}</select>`;
const inp = (name, val, ph = '', type = 'text', extra = '') => `<input data-k="${name}" type="${type}" value="${esc(val ?? '')}" placeholder="${esc(ph)}" ${extra}>`;
const lab = (t, c) => `<label class="f"><span>${esc(t)}</span>${c}</label>`;

function targetsHtml(t, i) {
  const ev = WF.trigger === 'event';
  const kinds = [['devices', 'Chosen devices'], ['tag', 'Devices with a tag'], ['os', 'All of one operating system'], ['all', 'Every device'], ...(ev ? [['event_device', 'The device that caused the event']] : [])];
  return lab('Run on', sel('t.type', t.type, kinds)) + (t.type === 'devices' ? lab('Devices (Ctrl-click for several)', `<select data-k="t.ids" multiple size="5">${DEVS.map(d => `<option value="${d.id}" ${(t.ids || []).includes(d.id) ? 'selected' : ''}>${esc(d.name)} (${esc(d.address)})</option>`).join('')}</select>`)
    : t.type === 'tag' ? lab('Tag', inp('t.tag', t.tag, 'e.g. servers')) : t.type === 'os' ? lab('Operating system', sel('t.os', t.os || 'windows', [['windows', 'Windows'], ['linux', 'Linux'], ['macos', 'macOS'], ['android', 'Android'], ['ios', 'iOS']])) : '');
}
function stepHtml(s, i, n) {
  let body = '';
  if (s.type === 'action') {
    const a = META.actions.find(x => x.id === s.action) || META.actions[0];
    body = lab('Action', sel('action', s.action, META.actions.map(x => [x.id, x.title + (x.role === 'admin' ? ' (admin)' : '')]))) + a.params.map(p => lab(p.name, inp('p.' + p.name, (s.params || {})[p.name] ?? p.default ?? '', p.required ? 'required' : ''))).join('') + targetsHtml(s.targets, i);
  } else if (s.type === 'scan') body = lab('Scan', sel('mode', s.mode, [['inventory', 'Inventory'], ['vulns', 'Vulnerabilities'], ['full', 'Inventory and vulnerabilities']])) + targetsHtml(s.targets, i);
  else if (s.type === 'ticket') body = lab('Title', inp('title', s.title, 'Use {{device}} or {{event}} for details of what started the run')) + lab('Details', `<textarea data-k="body" rows="2">${esc(s.body || '')}</textarea>`) + lab('Priority', sel('priority', s.priority, [['low', 'Low'], ['normal', 'Normal'], ['high', 'High'], ['urgent', 'Urgent']]));
  else if (s.type === 'notify') body = lab('Message', inp('message', s.message, 'Sent to the webhooks you set up under Settings (event workflow.notify)'));
  else if (s.type === 'wait') body = lab('Minutes to wait', inp('minutes', s.minutes, '', 'number', 'min="1" max="1440"'));
  else body = lab('Question shown to the approver', inp('message', s.message)) + lab('Give up after (hours)', inp('timeout_hours', s.timeout_hours, '', 'number', 'min="1" max="720"')) + `<label class="chk"><input type="checkbox" data-k="different_person" ${s.different_person ? 'checked' : ''}> A different person than the one who started it must approve</label>`;
  const err = ['action', 'scan', 'ticket'].includes(s.type) ? lab('If it fails', sel('on_error', s.on_error, [['stop', 'Stop the workflow'], ['continue', 'Carry on']])) : '';
  return `<div class="wf-step" data-i="${i}"><div class="wf-head"><b>${i + 1}.</b> ${sel('type', s.type, Object.entries(META.steps))}<span class="grow"></span>
    <button type="button" class="btn sm" data-wf="up" ${i ? '' : 'disabled'} aria-label="Move up">↑</button><button type="button" class="btn sm" data-wf="down" ${i < n - 1 ? '' : 'disabled'} aria-label="Move down">↓</button><button type="button" class="btn sm danger" data-wf="rm" aria-label="Remove step">×</button></div>${body}${err}</div>`;
}
function drawEditor(root) {
  const w = WF;
  root.innerHTML = `${lab('Name', inp('name', w.name, 'Patch Tuesday'))}${lab('Description', inp('description', w.description))}
  <div class="row2">${lab('Starts', sel('trigger', w.trigger, Object.entries(META.triggers)))}${w.trigger === 'schedule' ? lab(w.schedule_time ? 'Every (minutes, ignored with a time)' : 'Every (minutes)', inp('schedule_minutes', w.schedule_minutes, '', 'number', 'min="5"')) : w.trigger === 'event' ? lab('Event', sel('event', w.event || Object.keys(META.events)[0], Object.entries(META.events).map(([k, v]) => [k, `${k} — ${v}`]))) : '<div></div>'}</div>
  ${w.trigger === 'schedule' ? `<fieldset class="wf-days"><legend>Only on these days (none ticked = every day)</legend>${DAYS.map((d, i) => `<label class="chk"><input type="checkbox" data-day="${i}" ${(w.schedule_days || []).includes(i) ? 'checked' : ''}> ${d}</label>`).join(' ')}</fieldset>
  ${lab('At this time of day (optional — runs once on each chosen day, server time)', inp('schedule_time', w.schedule_time, '', 'time'))}` : ''}
  <h4>Steps</h4><div id="wf-steps">${w.steps.map((s, i) => stepHtml(s, i, w.steps.length)).join('')}</div><div class="toolbar"><select id="wf-add" aria-label="Add a step"><option value="">Add a step…</option>${Object.entries(META.steps).map(([k, v]) => `<option value="${k}">${esc(v)}</option>`).join('')}</select></div>`;
}
function setPath(o, key, val) { if (key.startsWith('t.')) o.targets[key.slice(2)] = val; else if (key.startsWith('p.')) (o.params = o.params || {})[key.slice(2)] = val; else o[key] = val; }
async function editor(w) {
  META = META || await api('/workflows/meta'); DEVS = await api('/devices');
  WF = w ? JSON.parse(JSON.stringify(w)) : blank();
  WF.schedule_days = String(WF.schedule_days || '').split(',').filter(x => x !== '').map(Number).concat(Array.isArray(w && w.schedule_days) ? w.schedule_days : []);
  WF.schedule_time = WF.schedule_time || '';
  const m = OD.modal({ title: w ? 'Edit workflow' : 'New workflow', wide: true, ok: 'Save', body: '<div id="wf-ed"></div>',
    onOk: async () => { const body = { name: WF.name, description: WF.description, trigger: WF.trigger, schedule_minutes: +WF.schedule_minutes || 0, schedule_days: WF.schedule_days, schedule_time: WF.schedule_time, event: WF.event || (WF.trigger === 'event' ? Object.keys(META.events)[0] : ''), enabled: WF.enabled, steps: WF.steps };
      await api(w ? '/workflows/' + w.id : '/workflows', { method: w ? 'PUT' : 'POST', body }); OD.render(); } });
  const root = $('#wf-ed', m.el); drawEditor(root);
  const read = (el, chg) => {
    const k = el.dataset.k; if (!k) return false;
    const step = el.closest('.wf-step'), tgt = step ? WF.steps[+step.dataset.i] : WF;
    let v = el.type === 'checkbox' ? el.checked : el.multiple ? [...el.selectedOptions].map(o => +o.value) : el.value;
    if (k === 'minutes' || k === 'timeout_hours') v = +v;
    if (k === 'type' && step) { WF.steps[+step.dataset.i] = newStep(v); drawEditor(root); return true; }
    if (k === 'action' && step) { tgt.action = v; tgt.params = {}; drawEditor(root); return true; }
    setPath(tgt, k, v);
    if (chg && (k === 'trigger' || k === 't.type')) { if (k === 'trigger' && v !== 'event') WF.steps.forEach(s => { if (s.targets && s.targets.type === 'event_device') s.targets = { type: 'devices', ids: [] }; }); if (k === 't.type') { const t = tgt.targets; tgt.targets = { type: v, ids: [] }; } drawEditor(root); return true; }
    return true;
  };
  root.addEventListener('input', e => { if (e.target.matches('input:not([type=checkbox]),textarea')) read(e.target, false); });
  root.addEventListener('change', e => {
    if (e.target.dataset.day !== undefined) { const d = +e.target.dataset.day; WF.schedule_days = WF.schedule_days.filter(x => x !== d); if (e.target.checked) WF.schedule_days.push(d); return; }
    if (e.target.dataset.k === 'schedule_time') { WF.schedule_time = e.target.value; drawEditor(root); return; }
    if (e.target.id === 'wf-add') { if (e.target.value) { WF.steps.push(newStep(e.target.value)); drawEditor(root); } return; }
    if (e.target.dataset.k) read(e.target, true);
  });
  root.addEventListener('click', e => {
    const b = e.target.closest('[data-wf]'); if (!b) return; const i = +b.closest('.wf-step').dataset.i, s = WF.steps;
    if (b.dataset.wf === 'rm') s.splice(i, 1); else { const j = b.dataset.wf === 'up' ? i - 1 : i + 1; [s[i], s[j]] = [s[j], s[i]]; }
    if (!s.length) s.push(newStep('notify')); drawEditor(root);
  });
}

document.addEventListener('keydown', e => { if ((e.key === 'Enter' || e.key === ' ') && e.target.classList && e.target.classList.contains('wf-run')) { e.preventDefault(); e.target.click(); } });
const note = (title, ok, fn) => OD.modal({ title, ok, body: field('Note (optional)', 'note', { ph: 'Shown in the run log' }), onOk: async el => { await fn(OD.formData(el).note || ''); OD.render(); } });
Object.assign(OD.acts, {
  'wf-new': () => editor(),
  'wf-edit': async el => editor((await api('/workflows')).find(w => w.id === +el.dataset.id)),
  'wf-run': el => OD.confirm('Start this workflow now?', async () => { await api(`/workflows/${el.dataset.id}/run`, { method: 'POST' }); OD.toast('Started', 'ok'); OD.render(); }, { ok: 'Start' }),
  'wf-toggle': async el => { await api(`/workflows/${el.dataset.id}/toggle`, { method: 'PUT' }); OD.render(); },
  'wf-del': el => OD.confirm('Delete this workflow and its history?', async () => { await api('/workflows/' + el.dataset.id, { method: 'DELETE' }); OD.render(); }, { ok: 'Delete' }),
  'wf-approve': el => note('Approve', 'Approve', n => api(`/workflows/runs/${el.dataset.id}/approve`, { method: 'POST', body: { note: n } })),
  'wf-reject': el => note('Reject', 'Reject', n => api(`/workflows/runs/${el.dataset.id}/reject`, { method: 'POST', body: { note: n } })),
  'wf-cancel': el => OD.confirm('Cancel this run?', async () => { await api(`/workflows/runs/${el.dataset.id}/cancel`, { method: 'POST' }); OD.render(); }, { ok: 'Cancel run' }),
  'wf-open': el => OD.go('/workflows/run/' + el.dataset.id),
  'wf-back': () => OD.go('/workflows'),
  'wf-sel': el => { SEL = el.dataset.id === 'all' ? 'all' : +el.dataset.id; paintRun($('#view'), +location.pathname.split('/').pop(), false); },
  'wf-st': el => { FILTER.st = el.dataset.id; paint(); },
  'wf-pick': el => { FILTER.wf = +el.value; paint(); },
  'wf-filter': el => { FILTER.wf = +el.dataset.id; paint(); document.getElementById('wf-runs-box')?.scrollIntoView({ behavior: 'smooth' }); },
  'wf-rerun': async el => { const r = await api(`/workflows/runs/${el.dataset.id}/rerun`, { method: 'POST' }); OD.go('/workflows/run/' + r.run_id); },
  'wf-delrun': el => OD.confirm('Delete this run and its log?', async () => { await api('/workflows/runs/' + el.dataset.id, { method: 'DELETE' }); OD.go('/workflows'); }, { ok: 'Delete' }),
  'wf-clear': () => OD.confirm(FILTER.wf ? 'Delete all finished runs of this workflow? Runs that are still running or waiting stay.' : 'Delete all finished runs of every workflow? Runs that are still running or waiting stay.', async () => { const r = await api('/workflows/runs' + (FILTER.wf ? '?workflow_id=' + FILTER.wf : ''), { method: 'DELETE' }); OD.toast(r.removed + ' run' + (r.removed === 1 ? '' : 's') + ' cleared', 'ok'); paint(); }, { ok: 'Clear runs', danger: true }),
});
})();
