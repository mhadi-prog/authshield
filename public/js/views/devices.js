import { api } from '../api.js';
import { h, pageHead, section, levelBadge, badge, confirmDialog, toast, friendly, ago, fmtDate } from '../ui.js';

function sessionsTable(sessions, rerender) {
  if (!sessions.length) return h('p', { class: 'empty' }, 'No active sessions.');
  const end = async (s) => {
    const ok = await confirmDialog({
      title: 'End this session?',
      message: `${s.device_label} will be signed out immediately.`,
      confirmLabel: 'End session', danger: true,
    });
    if (!ok) return;
    try {
      await api.del(`/account/sessions/${s.id}`);
      toast('Session ended.');
      rerender();
    } catch (e) { toast(friendly(e), 'error'); }
  };
  return h('div', { class: 'table-wrap' }, h('table', { class: 'table' },
    h('thead', {}, h('tr', {}, ...['Device', 'Network', 'Signed in', 'Last active', 'Risk', ''].map((t) => h('th', { scope: 'col' }, t)))),
    h('tbody', {}, sessions.map((s) => h('tr', {},
      h('td', {}, h('strong', {}, s.device_label), ' ', s.current && badge('This session', 'neutral')),
      h('td', { class: 'mono' }, s.ip_prefix || '-'),
      h('td', { class: 'num-cell', title: fmtDate(s.created_at) }, ago(s.created_at)),
      h('td', { class: 'num-cell', title: fmtDate(s.last_seen_at) }, ago(s.last_seen_at)),
      h('td', {}, levelBadge(s.risk_level)),
      h('td', {}, s.current ? null : h('button', { class: 'btn btn--small btn--danger', type: 'button', onclick: () => end(s) }, 'End session')))))));
}

function devicesTable(devices, rerender) {
  if (!devices.length) return h('p', { class: 'empty' }, 'No devices yet.');
  const forget = async (d) => {
    const ok = await confirmDialog({
      title: 'Forget this device?',
      message: `${d.label} will be signed out, and its next sign-in will be treated as a new device.`,
      confirmLabel: 'Forget device', danger: true,
    });
    if (!ok) return;
    try {
      await api.del(`/account/devices/${d.id}`);
      toast('Device forgotten.');
      rerender();
    } catch (e) { toast(friendly(e), 'error'); }
  };
  return h('div', { class: 'table-wrap' }, h('table', { class: 'table' },
    h('thead', {}, h('tr', {}, ...['Device', 'Network', 'First seen', 'Last seen', 'Trust', ''].map((t) => h('th', { scope: 'col' }, t)))),
    h('tbody', {}, devices.map((d) => h('tr', {},
      h('td', {}, h('strong', {}, d.label), ' ', d.current && badge('This device', 'neutral')),
      h('td', { class: 'mono' }, d.ip_prefix || '-'),
      h('td', { class: 'num-cell', title: fmtDate(d.first_seen_at) }, ago(d.first_seen_at)),
      h('td', { class: 'num-cell', title: fmtDate(d.last_seen_at) }, ago(d.last_seen_at)),
      h('td', {}, d.trusted ? badge('Trusted', 'low') : badge('Not yet trusted', 'neutral')),
      h('td', {}, d.current ? null : h('button', { class: 'btn btn--small', type: 'button', onclick: () => forget(d) }, 'Forget')))))));
}

export async function devicesView() {
  const page = h('div', { class: 'page' });
  async function render() {
    const [{ sessions }, { devices }] = await Promise.all([api.get('/account/sessions'), api.get('/account/devices')]);
    page.replaceChildren(
      pageHead('Devices and sessions', 'See where your account is signed in, and end anything you do not recognise.'),
      section('Where you are signed in', 'Sessions that are still active. Ending one signs that browser out straight away.', sessionsTable(sessions, render)),
      section('Devices we recognise', 'A device becomes trusted after you confirm it with an authenticator code, and trusted devices score lower at sign-in. Forgetting one also ends its sessions.', devicesTable(devices, render)));
  }
  await render();
  return page;
}
