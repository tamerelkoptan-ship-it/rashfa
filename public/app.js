'use strict';
// كل النصوص تُدرج عبر textContent فقط (لا innerHTML) لمنع XSS.
const $ = (id) => document.getElementById(id);
let csrf = '';
let me = null;
let mode = 'login';
let mode2 = 'url';

async function api(method, path, body) {
  const headers = { Accept: 'application/json' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (csrf) headers['X-CSRF-Token'] = csrf;
  const res = await fetch(path, { method, headers, credentials: 'same-origin', body: body === undefined ? undefined : JSON.stringify(body) });
  let data = {};
  try { data = await res.json(); } catch { /* رد فارغ */ }
  if (!res.ok) throw new Error(data.error || 'حدث خطأ، حاول مرة أخرى');
  return data;
}

function setMsg(el, text, isErr) {
  el.textContent = text || '';
  el.classList.toggle('err', Boolean(isErr));
}

function render() {
  const authed = Boolean(me);
  $('gate').hidden = authed;
  $('sum-form').hidden = !authed;
  $('open-auth').hidden = authed;
  $('logout').hidden = !authed;
  $('who').hidden = !authed;
  $('del-account').hidden = !authed;
  if (authed) {
    $('who').textContent = me.email;
    $('quota').textContent = `المتبقي اليوم: ${Math.max(0, me.quota - me.used)} من ${me.quota}`;
  } else {
    $('result').hidden = true;
  }
}

function showResult(item, transcript) {
  $('r-title').textContent = item.title;
  $('r-summary').textContent = item.summary;
  const ul = $('r-points');
  ul.replaceChildren(...item.points.map((p) => Object.assign(document.createElement('li'), { textContent: p })));
  $('r-text').textContent = transcript || '';
  $('r-text').parentElement.hidden = !transcript;
  $('result').hidden = false;
}

async function loadHistory() {
  const list = $('history');
  if (!me) { list.replaceChildren(); $('history-empty').hidden = false; return; }
  const { items } = await api('GET', '/api/items');
  $('history-empty').hidden = items.length > 0;
  list.replaceChildren(...items.map((it) => {
    const li = document.createElement('li');
    const open = Object.assign(document.createElement('button'), { type: 'button', className: 'open', textContent: it.title });
    open.addEventListener('click', () => { showResult(it, ''); $('result').scrollIntoView({ behavior: 'smooth' }); });
    const del = Object.assign(document.createElement('button'), { type: 'button', className: 'del', textContent: 'حذف' });
    del.setAttribute('aria-label', `حذف ${it.title}`);
    del.addEventListener('click', async () => {
      try { await api('DELETE', `/api/items/${encodeURIComponent(it.id)}`); await refresh(); } catch (e) { setMsg($('sum-msg'), e.message, true); }
    });
    li.append(open, del);
    return li;
  }));
}

async function refresh() {
  const data = await api('GET', '/api/me');
  me = data.user;
  csrf = data.csrf || '';
  render();
  await loadHistory().catch(() => {});
}

function setAuthMode(next) {
  mode = next;
  const reg = next === 'register';
  $('auth-title').textContent = reg ? 'إنشاء حساب' : 'تسجيل الدخول';
  $('auth-go').textContent = reg ? 'إنشاء الحساب' : 'دخول';
  $('auth-switch').textContent = reg ? 'لدي حساب بالفعل' : 'إنشاء حساب جديد';
  $('a-pass').autocomplete = reg ? 'new-password' : 'current-password';
  setMsg($('auth-msg'), '');
}

function openAuth(next) {
  setAuthMode(next || 'login');
  $('auth-form').reset();
  if (!$('auth').open) $('auth').showModal();
  $('a-email').focus();
}

function setTab(t) {
  mode2 = t;
  $('tab-url').classList.toggle('on', t === 'url');
  $('tab-text').classList.toggle('on', t === 'text');
  $('tab-url').setAttribute('aria-selected', String(t === 'url'));
  $('tab-text').setAttribute('aria-selected', String(t === 'text'));
  $('lbl-url').hidden = t !== 'url';
  $('lbl-text').hidden = t !== 'text';
}

$('open-auth').addEventListener('click', () => openAuth('login'));
$('gate-btn').addEventListener('click', () => openAuth('register'));
$('auth-close').addEventListener('click', () => $('auth').close());
$('auth-switch').addEventListener('click', () => setAuthMode(mode === 'login' ? 'register' : 'login'));
$('tab-url').addEventListener('click', () => setTab('url'));
$('tab-text').addEventListener('click', () => setTab('text'));

$('auth-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const btn = $('auth-go');
  btn.disabled = true;
  try {
    await api('POST', mode === 'register' ? '/api/register' : '/api/login', { email: $('a-email').value, password: $('a-pass').value });
    $('auth-form').reset();
    $('auth').close();
    await refresh();
  } catch (err) {
    setMsg($('auth-msg'), err.message, true);
  } finally {
    btn.disabled = false;
  }
});

$('logout').addEventListener('click', async () => {
  try { await api('POST', '/api/logout', {}); } catch { /* تجاهل */ }
  me = null; csrf = '';
  render();
  await loadHistory();
});

$('del-account').addEventListener('click', async () => {
  const password = $('a-pass').value;
  if (!password) return setMsg($('auth-msg'), 'اكتب كلمة المرور الحالية في الحقل أعلاه لتأكيد الحذف', true);
  try {
    await api('DELETE', '/api/account', { password });
    $('auth').close();
    me = null; csrf = '';
    render();
    await loadHistory();
  } catch (err) {
    setMsg($('auth-msg'), err.message, true);
  }
});

$('sum-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const btn = $('go');
  const payload = mode2 === 'url' ? { url: $('in-url').value.trim() } : { text: $('in-text').value };
  btn.disabled = true;
  setMsg($('sum-msg'), 'جاري التلخيص...');
  try {
    const { item, transcript } = await api('POST', '/api/summarize', payload);
    setMsg($('sum-msg'), '');
    showResult(item, transcript);
    await refresh();
  } catch (err) {
    setMsg($('sum-msg'), err.message, true);
  } finally {
    btn.disabled = false;
  }
});

refresh().catch(() => setMsg($('sum-msg'), 'تعذر الاتصال بالخادم', true));
