/* Workflows: automated (schedule, event) and manual (button, approval steps) sequences */
(() => {
'use strict';
const { esc, api, badge, fmt, table, card, btn, field, $, $$ } = OD;
let META = null, DEVS = [], WF = null;  // WF: the workflow being edited { id, name, ..., steps }

const STATUS = { running: 'info', waiting: 'medium', done: 'ok', failed: 'critical', rejected: 'high', cancelled: 'unknown' };
const trig = w => w.trigger === 'schedule' ? `Every ${w.schedule_minutes >= 1440 && w.schedule_minutes % 1440 === 0 ? w.schedule_minutes / 1440 + ' d' : w.schedule_minutes >= 60 && w.schedule_minutes % 60 === 0 ? w.schedule_minutes / 60 + ' h' : w.schedule_minutes + ' min'}` : w.trigger === 'event' ? `When ${esc(w.event)}` : 'By hand';

OD.routes.workflows = { title: 'Workflows', crumb: 'Automation', live: true, async render(el) { await paint(el); }, async live() { if (!document.querySelector('.modal')) await paint(); } };

async function paint(el = $('#view')) {
  const [wfs, runs] = await Promise.all([api('/workflows'), api('/workflows/runs')]);
  const waiting = runs.filter(r => r.status === 'waiting' && r.waiting_for && !/^Waiting \d+ minutes$/.test(r.waiting_for));
  el.innerHTML = `<div class="toolbar"><span class="grow"></span>${OD.can('admin') ? btn('New workflow', 'wf-new', { icon: 'plus', cls: 'primary' }) : ''}</div>
  <p class="hint">A workflow is a list of steps. Start it by hand, on a schedule, or when something happens (a device goes offline, a critical finding appears…). Add an approval step to make a person confirm before it carries on.</p>
  ${waiting.length ? card('Waiting for you', table([{ h: 'Workflow', f: r => `<b>${esc(r.workflow_name)}</b>` }, { h: 'Question', f: r => esc(r.waiting_for) }, { h: 'Started', f: r => fmt.ago(r.started) },
    { h: '', cls: 'right nowrap', f: r => btn('Approve', 'wf-approve', { id: r.id, cls: 'sm primary' }) + ' ' + btn('Reject', 'wf-reject', { id: r.id, cls: 'sm' }) }], waiting)) : ''}
  <div class="card mt">${table([{ h: 'Workflow', f: w => `<b>${esc(w.name)}</b><div class="muted">${esc(w.description || '')}</div>` }, { h: 'Starts', f: trig }, { h: 'Steps', f: w => w.steps.length },
    { h: 'State', f: w => w.enabled ? badge('on', 'ok') : badge('paused', 'unknown') }, { h: 'Last run', f: w => w.last ? badge(w.last.status, STATUS[w.last.status]) + ' <span class="muted">' + fmt.ago(w.last.started) + '</span>' : '<span class="muted">never</span>' },
    { h: '', cls: 'right nowrap', f: w => btn('Run', 'wf-run', { id: w.id, cls: 'sm primary' }) + ' ' + (OD.can('admin') ? btn('Edit', 'wf-edit', { id: w.id, cls: 'sm' }) + ' ' + btn(w.enabled ? 'Pause' : 'Resume', 'wf-toggle', { id: w.id, cls: 'sm' }) + ' ' + btn('', 'wf-del', { id: w.id, cls: 'sm danger', icon: 'trash', extra: 'aria-label="Delete"' }) : '') }], wfs, { empty: 'No workflows yet' })}</div>
  ${card('Recent runs', table([{ h: '#', f: r => r.id }, { h: 'Workflow', f: r => esc(r.workflow_name) }, { h: 'Status', f: r => badge(r.status, STATUS[r.status]) }, { h: 'Started by', f: r => esc(r.trigger.startsWith('event:') ? 'event' : r.started_by) }, { h: 'Started', f: r => fmt.ago(r.started) }, { h: '', cls: 'right', f: r => btn('Log', 'wf-log', { id: r.id, cls: 'sm' }) }], runs, { empty: 'No runs yet' }))}`;
  el._wfs = wfs;
}

/* ---------- editor ---------- */
const blank = () => ({ name: '', description: '', trigger: 'manual', schedule_minutes: 60, event: '', enabled: true, steps: [{ type: 'notify', message: '' }] });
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
  <div class="row2">${lab('Starts', sel('trigger', w.trigger, Object.entries(META.triggers)))}${w.trigger === 'schedule' ? lab('Every (minutes)', inp('schedule_minutes', w.schedule_minutes, '', 'number', 'min="5"')) : w.trigger === 'event' ? lab('Event', sel('event', w.event || Object.keys(META.events)[0], Object.entries(META.events).map(([k, v]) => [k, `${k} — ${v}`]))) : '<div></div>'}</div>
  <h4>Steps</h4><div id="wf-steps">${w.steps.map((s, i) => stepHtml(s, i, w.steps.length)).join('')}</div><div class="toolbar"><select id="wf-add" aria-label="Add a step"><option value="">Add a step…</option>${Object.entries(META.steps).map(([k, v]) => `<option value="${k}">${esc(v)}</option>`).join('')}</select></div>`;
}
function setPath(o, key, val) { if (key.startsWith('t.')) o.targets[key.slice(2)] = val; else if (key.startsWith('p.')) (o.params = o.params || {})[key.slice(2)] = val; else o[key] = val; }
async function editor(w) {
  META = META || await api('/workflows/meta'); DEVS = await api('/devices');
  WF = w ? JSON.parse(JSON.stringify(w)) : blank();
  const m = OD.modal({ title: w ? 'Edit workflow' : 'New workflow', wide: true, ok: 'Save', body: '<div id="wf-ed"></div>',
    onOk: async () => { const body = { name: WF.name, description: WF.description, trigger: WF.trigger, schedule_minutes: +WF.schedule_minutes || 0, event: WF.event || (WF.trigger === 'event' ? Object.keys(META.events)[0] : ''), enabled: WF.enabled, steps: WF.steps };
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
    if (e.target.id === 'wf-add') { if (e.target.value) { WF.steps.push(newStep(e.target.value)); drawEditor(root); } return; }
    if (e.target.dataset.k) read(e.target, true);
  });
  root.addEventListener('click', e => {
    const b = e.target.closest('[data-wf]'); if (!b) return; const i = +b.closest('.wf-step').dataset.i, s = WF.steps;
    if (b.dataset.wf === 'rm') s.splice(i, 1); else { const j = b.dataset.wf === 'up' ? i - 1 : i + 1; [s[i], s[j]] = [s[j], s[i]]; }
    if (!s.length) s.push(newStep('notify')); drawEditor(root);
  });
}

const note = (title, ok, fn) => OD.modal({ title, ok, body: field('Note (optional)', 'note', { ph: 'Shown in the run log' }), onOk: async el => { await fn(OD.formData(el).note || ''); OD.render(); } });
Object.assign(OD.acts, {
  'wf-new': () => editor(),
  'wf-edit': async el => editor((await api('/workflows')).find(w => w.id === +el.dataset.id)),
  'wf-run': el => OD.confirm('Start this workflow now?', async () => { await api(`/workflows/${el.dataset.id}/run`, { method: 'POST' }); OD.toast('Started', 'ok'); OD.render(); }, { ok: 'Start' }),
  'wf-toggle': async el => { await api(`/workflows/${el.dataset.id}/toggle`, { method: 'PUT' }); OD.render(); },
  'wf-del': el => OD.confirm('Delete this workflow and its history?', async () => { await api('/workflows/' + el.dataset.id, { method: 'DELETE' }); OD.render(); }, { ok: 'Delete' }),
  'wf-approve': el => note('Approve', 'Approve', n => api(`/workflows/runs/${el.dataset.id}/approve`, { method: 'POST', body: { note: n } })),
  'wf-reject': el => note('Reject', 'Reject', n => api(`/workflows/runs/${el.dataset.id}/reject`, { method: 'POST', body: { note: n } })),
  'wf-log': async el => { const r = await api('/workflows/runs/' + el.dataset.id); OD.modal({ title: `Run #${r.id} — ${r.workflow_name}`, wide: true, footer: false, body: `<div style="margin-bottom:10px">${badge(r.status, STATUS[r.status])} <span class="muted">${esc(r.trigger)}</span>${['running', 'waiting'].includes(r.status) ? ' ' + btn('Cancel run', 'wf-cancel', { id: r.id, cls: 'sm danger' }) : ''}</div><pre class="out">${esc(r.log || '(nothing yet)')}</pre>` }); },
  'wf-cancel': el => OD.confirm('Cancel this run?', async () => { await api(`/workflows/runs/${el.dataset.id}/cancel`, { method: 'POST' }); document.querySelector('.modal-backdrop, .overlay')?.remove(); OD.render(); }, { ok: 'Cancel run' }),
});
})();
