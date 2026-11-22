import { api } from '../api.js';
import { h, field, errorBox, withBusy, friendly, ruler, ruleList, toast } from '../ui.js';

// Illustration only: the weights are the defaults, shown so a visitor can see what the product does.
const SCENARIOS = [
  { label: 'Usual laptop', title: 'Your usual laptop, mid-afternoon', score: 0, rules: [],
    outcome: 'Nothing unusual. Password is enough.' },
  { label: 'New phone, 2 a.m.', title: 'A new phone at 2 a.m.', score: 40,
    rules: [{ rule: 'R1_NEW_DEVICE', weight: 30 }, { rule: 'R4_UNUSUAL_HOUR', weight: 10 }],
    outcome: 'Medium. An authenticator code is required.' },
  { label: 'After failed attempts', title: 'The same phone after three failed attempts', score: 65,
    rules: [{ rule: 'R1_NEW_DEVICE', weight: 30 }, { rule: 'R4_UNUSUAL_HOUR', weight: 10 }, { rule: 'R3_RECENT_FAILURES', weight: 25 }],
    outcome: 'High. A code and a fresh step-up are required.' },
  { label: 'Under attack', title: 'Failed attempts and rapid retries from a new phone', score: 85,
    rules: [{ rule: 'R1_NEW_DEVICE', weight: 30 }, { rule: 'R4_UNUSUAL_HOUR', weight: 10 }, { rule: 'R3_RECENT_FAILURES', weight: 25 }, { rule: 'R5_RAPID_RETRY', weight: 20 }],
    outcome: 'Critical. Sign-in is blocked and the account is locked.' },
];

function story() {
  const meter = ruler({ score: SCENARIOS[1].score, animate: true });
  const title = h('p', { class: 'demo__title' }, SCENARIOS[1].title);
  const outcome = h('p', { class: 'muted' }, SCENARIOS[1].outcome);
  const rulesHost = h('div', {}, ruleList(SCENARIOS[1].rules));
  const buttons = SCENARIOS.map((s, i) => h('button', {
    class: 'scenario', type: 'button', 'aria-pressed': String(i === 1),
    onclick: () => {
      buttons.forEach((b, j) => b.setAttribute('aria-pressed', String(i === j)));
      meter.update({ score: s.score });
      title.textContent = s.title;
      outcome.textContent = s.outcome;
      rulesHost.replaceChildren(ruleList(s.rules));
    },
  }, s.label));

  return h('aside', { class: 'auth__story' },
    h('div', { class: 'brand' }, brandMark(), 'AuthShield'),
    h('h1', {}, 'The more unusual the sign-in, the more we ask.'),
    h('p', {}, 'Every sign-in is scored from what we can observe. Familiar activity goes straight through. Unfamiliar activity has to prove it is you.'),
    h('div', { class: 'demo', 'aria-label': 'Example of how a sign-in is scored' },
      h('p', { class: 'demo__label' }, 'Example: pick a situation'),
      h('div', { class: 'scenarios' }, buttons),
      title, meter, outcome, rulesHost));
}

export function brandMark() {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 32 32');
  svg.setAttribute('width', '28');
  svg.setAttribute('height', '28');
  svg.setAttribute('aria-hidden', 'true');
  const make = (tag, attrs) => {
    const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    return el;
  };
  svg.append(
    make('rect', { width: '32', height: '32', rx: '8', fill: 'var(--ink)' }),
    make('path', { d: 'M16 5.5 25 9v7c0 5.2-3.7 8.6-9 10.5C10.7 24.6 7 21.2 7 16V9z', fill: 'none', stroke: 'var(--paper)', 'stroke-width': '2', 'stroke-linejoin': 'round' }),
    make('path', { d: 'M11 16.5h10', stroke: 'var(--paper)', 'stroke-width': '2', 'stroke-linecap': 'round' }),
    make('circle', { cx: '17.5', cy: '16.5', r: '2.2', fill: 'var(--high)' }),
  );
  return svg;
}

// onAuthed receives the sign-in response once every required step has passed.
export function renderAuth({ notice, onAuthed }) {
  const card = h('div', { class: 'auth__card' });
  let mode = 'signin';
  let flash = notice || '';

  function tabs() {
    const mk = (id, text) => h('button', {
      type: 'button', role: 'tab', 'aria-selected': String(mode === id),
      onclick: () => { mode = id; flash = ''; draw(); },
    }, text);
    return h('div', { class: 'auth__tabs', role: 'tablist' }, mk('signin', 'Sign in'), mk('register', 'Create account'));
  }

  function signInForm(prefill = '') {
    const user = field({ label: 'Username', name: 'username', autocomplete: 'username', value: prefill, maxlength: 32 });
    const pass = field({ label: 'Password', name: 'password', type: 'password', autocomplete: 'current-password', maxlength: 128 });
    const err = errorBox();
    const submit = h('button', { class: 'btn btn--primary btn--block', type: 'submit' }, 'Sign in');
    const form = h('form', { class: 'form', novalidate: true,
      onsubmit: async (e) => {
        e.preventDefault();
        err.clear();
        if (!user.input.value.trim() || !pass.input.value) return err.show('Enter your username and password.');
        await withBusy(submit, async () => {
          try {
            const res = await api.post('/auth/login', { username: user.input.value, password: pass.input.value });
            if (res.mfa_required) { codeStep(res.challenge); return; }
            onAuthed(res);
          } catch (ex) { err.show(friendly(ex)); }
        });
      } },
      flash && h('p', { class: 'form-note', role: 'status' }, flash), user.el, pass.el, err, submit);
    return { form, focus: () => (prefill ? pass.input : user.input).focus() };
  }

  function registerForm() {
    const user = field({ label: 'Username', name: 'username', autocomplete: 'username', maxlength: 32,
      hint: '3 to 32 characters: lowercase letters, numbers, dot, dash or underscore.' });
    const mail = field({ label: 'Email', name: 'email', type: 'email', autocomplete: 'email', maxlength: 254 });
    const pass = field({ label: 'Password', name: 'password', type: 'password', autocomplete: 'new-password', maxlength: 128,
      hint: 'At least 12 characters. A long phrase works well.' });
    const err = errorBox();
    const submit = h('button', { class: 'btn btn--primary btn--block', type: 'submit' }, 'Create account');
    const form = h('form', { class: 'form', novalidate: true,
      onsubmit: async (e) => {
        e.preventDefault();
        err.clear();
        const u = user.input.value.trim().toLowerCase();
        if (!/^[a-z0-9_.-]{3,32}$/.test(u)) return err.show('Username must be 3 to 32 characters: lowercase letters, numbers, dot, dash or underscore.');
        if (!mail.input.value.includes('@')) return err.show('Enter a valid email address.');
        if (pass.input.value.length < 12) return err.show('Password must be at least 12 characters.');
        await withBusy(submit, async () => {
          try {
            await api.post('/auth/register', { username: u, email: mail.input.value, password: pass.input.value });
            mode = 'signin';
            flash = 'Account created. Sign in to continue.';
            draw(u);
          } catch (ex) { err.show(friendly(ex)); }
        });
      } }, user.el, mail.el, pass.el, err, submit);
    return { form, focus: () => user.input.focus() };
  }

  // Step 2 of sign-in: authenticator code, or a recovery code instead.
  function codeStep(challenge) {
    let useRecovery = false;
    const err = errorBox();
    const host = h('div', { class: 'form' });

    function drawStep() {
      const input = useRecovery
        ? field({ label: 'Recovery code', name: 'recovery', autocomplete: 'off', maxlength: 11, hint: 'Format: XXXXX-XXXXX. Each code works once.', className: 'code-input' })
        : field({ label: 'Authenticator code', name: 'code', autocomplete: 'one-time-code', inputmode: 'numeric', maxlength: 6, hint: 'The 6-digit code from your authenticator app.', className: 'code-input' });
      const submit = h('button', { class: 'btn btn--primary btn--block', type: 'submit' }, 'Verify');
      const form = h('form', { class: 'form', novalidate: true,
        onsubmit: async (e) => {
          e.preventDefault();
          err.clear();
          const value = input.input.value.trim();
          if (!value) return err.show(useRecovery ? 'Enter a recovery code.' : 'Enter the 6-digit code.');
          await withBusy(submit, async () => {
            try {
              const body = useRecovery ? { challenge, recovery_code: value } : { challenge, totp_code: value };
              onAuthed(await api.post('/auth/login/verify', body));
            } catch (ex) {
              if (ex.status === 401 && /challenge/i.test(ex.message)) {
                flash = 'That sign-in expired. Start again.';
                mode = 'signin';
                return draw();
              }
              err.show(friendly(ex));
            }
          });
        } },
        input.el, err, submit,
        h('button', { class: 'link-btn', type: 'button', onclick: () => { useRecovery = !useRecovery; err.clear(); drawStep(); } },
          useRecovery ? 'Use my authenticator app instead' : 'Use a recovery code instead'));
      host.replaceChildren(form);
      input.input.focus();
    }

    card.replaceChildren(
      h('div', { class: 'auth__mobile-brand brand' }, brandMark(), 'AuthShield'),
      h('div', { class: 'stack' }, h('h2', {}, 'Confirm it is you'), h('p', { class: 'muted' }, 'Your password was correct. One more step.')),
      host,
      h('button', { class: 'link-btn', type: 'button', onclick: () => { flash = ''; mode = 'signin'; draw(); } }, 'Back to sign in'));
    drawStep();
  }

  function draw(prefill) {
    const view = mode === 'signin' ? signInForm(prefill) : registerForm();
    card.replaceChildren(
      h('div', { class: 'auth__mobile-brand brand' }, brandMark(), 'AuthShield'),
      tabs(),
      h('h2', {}, mode === 'signin' ? 'Welcome back' : 'Create your account'),
      view.form);
    view.focus();
  }

  draw();
  if (notice) toast(notice);
  return h('div', { class: 'auth' }, story(), h('main', { class: 'auth__main' }, card));
}
