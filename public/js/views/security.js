import { api } from '../api.js';
import {
  h, pageHead, field, errorBox, withBusy, friendly, toast, modal, copyText, downloadText, groupKey, badge,
} from '../ui.js';

// Recovery codes are shown once. The dialog cannot be dismissed until the user confirms they saved them.
function showRecoveryCodes(codes, { title = 'Save your recovery codes', onDone } = {}) {
  const text = `AuthShield recovery codes\nEach code works once.\n\n${codes.join('\n')}\n`;
  const done = h('button', { class: 'btn btn--primary', type: 'button', disabled: true }, 'Done');
  const ack = h('input', { type: 'checkbox', id: 'ack-saved' });
  const copy = h('button', { class: 'btn btn--small', type: 'button',
    onclick: async () => toast((await copyText(codes.join('\n'))) ? 'Codes copied.' : 'Could not copy. Select and copy them by hand.') }, 'Copy all');
  const save = h('button', { class: 'btn btn--small', type: 'button',
    onclick: () => downloadText('authshield-recovery-codes.txt', text) }, 'Download as text file');
  const dlg = modal({
    title, locked: true, onClose: onDone,
    body: h('div', { class: 'stack' },
      h('p', { class: 'modal__text' }, 'If you lose your phone, each of these signs you in once. They are shown only now, so store them somewhere safe, like a password manager.'),
      h('ul', { class: 'codes' }, codes.map((c) => h('li', {}, c))),
      h('div', { class: 'toolbar' }, copy, save),
      h('label', { class: 'check', for: 'ack-saved' }, ack, 'I have saved these codes'),
      h('div', { class: 'modal__actions' }, done)),
  });
  ack.addEventListener('change', () => { done.disabled = !ack.checked; dlg.locked = !ack.checked; });
  done.addEventListener('click', () => { dlg.locked = false; dlg.close(); });
}

function totpSection(me, rerender) {
  const host = h('section', { class: 'section' });
  const head = h('div', { class: 'section__head' }, h('h2', {}, 'Authenticator app'),
    h('p', {}, 'A second step at sign-in, from an app like Google Authenticator, 1Password or Authy.'));

  function drawOff() {
    const start = h('button', { class: 'btn btn--primary', type: 'button' }, 'Set up authenticator');
    start.addEventListener('click', () => withBusy(start, async () => {
      try { drawSetup(await api.post('/mfa/totp/enroll')); } catch (e) { toast(friendly(e), 'error'); }
    }));
    host.replaceChildren(head, h('div', { class: 'row' },
      h('div', {}, h('div', { class: 'row__title' }, 'Status', badge('Off', 'medium')),
        h('p', { class: 'row__text' }, 'Without it, anyone with your password can sign in from anywhere.')),
      start));
  }

  function drawSetup(r) {
    const code = field({ label: 'Code from the app', name: 'code', autocomplete: 'one-time-code', inputmode: 'numeric', maxlength: 6, className: 'code-input' });
    const err = errorBox();
    const confirmBtn = h('button', { class: 'btn btn--primary', type: 'submit' }, 'Turn on');
    const form = h('form', { class: 'form', novalidate: true,
      onsubmit: async (e) => {
        e.preventDefault();
        err.clear();
        const v = code.input.value.trim();
        if (!/^\d{6}$/.test(v)) return err.show('Enter the 6-digit code from the app.');
        await withBusy(confirmBtn, async () => {
          try {
            const res = await api.post('/mfa/totp/confirm', { code: v });
            showRecoveryCodes(res.recovery_codes, { onDone: rerender });
          } catch (ex) {
            err.show(ex.code === 'VALIDATION_FAILED' ? 'That code did not match. Wait for a new code in the app, then try again.' : friendly(ex));
          }
        });
      } },
      code.el, err,
      h('div', { class: 'toolbar' }, confirmBtn, h('button', { class: 'btn', type: 'button', onclick: rerender }, 'Cancel')));

    host.replaceChildren(head, h('div', { class: 'setup' },
      h('img', { class: 'qr', src: r.qr_data_url, alt: 'QR code to scan with your authenticator app', width: '240', height: '240' }),
      h('div', { class: 'stack' },
        h('div', { class: 'stack' },
          h('h3', {}, '1. Scan the QR code'),
          h('p', { class: 'muted' }, 'Open your authenticator app and add an account by scanning the code.')),
        h('div', { class: 'stack' },
          h('p', { class: 'muted small' }, 'Cannot scan? Enter this key by hand:'),
          h('p', { class: 'secret' }, groupKey(r.secret)),
          h('button', { class: 'btn btn--small', type: 'button', style: { justifySelf: 'start' },
            onclick: async () => toast((await copyText(r.secret)) ? 'Key copied.' : 'Could not copy the key.') }, 'Copy key')),
        h('h3', {}, '2. Enter the code it shows'),
        form)));
  }

  function drawOn() {
    const off = h('button', { class: 'btn btn--danger', type: 'button', onclick: () => openDisable(rerender) }, 'Turn off…');
    host.replaceChildren(head, h('div', { class: 'row' },
      h('div', {}, h('div', { class: 'row__title' }, 'Status', badge('On', 'low')),
        h('p', { class: 'row__text' }, 'Asked for at every sign-in. Devices where you have used it score as more trusted.')),
      off));
  }

  (me.user.totp_enabled ? drawOn : drawOff)();
  return host;
}

function openDisable(rerender) {
  const pw = field({ label: 'Password', name: 'password', type: 'password', autocomplete: 'current-password', maxlength: 128 });
  const code = field({ label: 'Authenticator code', name: 'code', autocomplete: 'one-time-code', inputmode: 'numeric', maxlength: 6, className: 'code-input',
    hint: 'Each code works once, so wait for a new one if you just used it.' });
  const err = errorBox();
  const submit = h('button', { class: 'btn btn--danger-solid', type: 'submit' }, 'Turn off authenticator');
  const dlg = modal({
    title: 'Turn off authenticator app',
    body: h('form', { class: 'form', novalidate: true,
      onsubmit: async (e) => {
        e.preventDefault();
        err.clear();
        if (!pw.input.value) return err.show('Enter your password.');
        if (!/^\d{6}$/.test(code.input.value.trim())) return err.show('Enter the 6-digit code.');
        await withBusy(submit, async () => {
          try {
            await api.post('/mfa/totp/disable', { password: pw.input.value, code: code.input.value.trim() });
            dlg.close();
            toast('Authenticator app turned off.');
            rerender();
          } catch (ex) { err.show(ex.code === 'AUTH_INVALID' ? 'The password or code was not right.' : friendly(ex)); }
        });
      } },
      h('p', { class: 'modal__text' }, 'Your recovery codes will stop working, and sign-ins will rely on your password alone.'),
      pw.el, code.el, err,
      h('div', { class: 'modal__actions' }, h('button', { class: 'btn', type: 'button', onclick: () => dlg.close() }, 'Cancel'), submit)),
  });
  pw.input.focus();
}

function recoverySection(recovery, rerender) {
  const pips = h('span', { class: 'pips', role: 'img', 'aria-label': `${recovery.remaining} of ${recovery.batch_size} codes left` },
    Array.from({ length: recovery.batch_size }, (_, i) =>
      h('span', { class: `pip${i >= recovery.remaining ? ' pip--used' : ''}${recovery.remaining <= 3 && i < recovery.remaining ? ' pip--low' : ''}` })));
  return h('section', { class: 'section' },
    h('div', { class: 'section__head' }, h('h2', {}, 'Recovery codes'),
      h('p', {}, 'Single-use codes that sign you in when your phone is not available.')),
    h('div', { class: 'row' },
      h('div', {}, h('div', { class: 'row__title' }, pips, h('span', { class: 'muted num' }, `${recovery.remaining} of ${recovery.batch_size} left`)),
        h('p', { class: 'row__text' }, 'Generating a new set ends the old one. If this sign-in looks unusual, we will also ask for a current authenticator code.')),
      h('button', { class: 'btn', type: 'button', onclick: () => regenerate(rerender) }, 'Generate new codes…')));
}

// Regenerating is a sensitive action: the server may answer STEPUP_REQUIRED, in which case the
// same dialog asks for a current authenticator code and then retries.
function regenerate(rerender) {
  const pw = field({ label: 'Password', name: 'password', type: 'password', autocomplete: 'current-password', maxlength: 128 });
  const code = field({ label: 'Authenticator code', name: 'code', autocomplete: 'one-time-code', inputmode: 'numeric', maxlength: 6, className: 'code-input',
    hint: 'Each code works once, so wait for a new one if you just used it.' });
  const codeBox = h('div', { hidden: true }, code.el);
  const err = errorBox();
  let stepUp = false;
  const submit = h('button', { class: 'btn btn--primary', type: 'submit' }, 'Generate new codes');
  const dlg = modal({
    title: 'Generate new recovery codes',
    body: h('form', { class: 'form', novalidate: true,
      onsubmit: async (e) => {
        e.preventDefault();
        err.clear();
        if (!pw.input.value) return err.show('Enter your password.');
        await withBusy(submit, async () => {
          try {
            if (stepUp) {
              const c = code.input.value.trim();
              if (!/^\d{6}$/.test(c)) return err.show('Enter the 6-digit code.');
              await api.post('/auth/step-up', { password: pw.input.value, totp_code: c });
            }
            const r = await api.post('/mfa/recovery/regenerate', { password: pw.input.value });
            dlg.close();
            showRecoveryCodes(r.recovery_codes, { title: 'Your new recovery codes', onDone: rerender });
          } catch (ex) {
            if (ex.code === 'STEPUP_REQUIRED') {
              stepUp = true;
              codeBox.hidden = false;
              err.show('This is a sensitive change. Enter a current authenticator code to continue.');
              code.input.focus();
            } else {
              err.show(ex.code === 'AUTH_INVALID' ? 'The password or code was not right.' : friendly(ex));
            }
          }
        });
      } },
      h('p', { class: 'modal__text' }, 'Your current codes will stop working as soon as the new ones are created.'),
      pw.el, codeBox, err,
      h('div', { class: 'modal__actions' }, h('button', { class: 'btn', type: 'button', onclick: () => dlg.close() }, 'Cancel'), submit)),
  });
  pw.input.focus();
}

export async function securityView(ctx) {
  const page = h('div', { class: 'page' });
  async function render() {
    await ctx.refreshMe();
    const me = ctx.me;
    const recovery = me.user.totp_enabled ? await api.get('/mfa/recovery/status') : null;
    page.replaceChildren(
      pageHead('Security', 'Control how sign-ins to this account are checked.'),
      totpSection(me, render),
      recovery && recoverySection(recovery, render));
  }
  await render();
  return page;
}
