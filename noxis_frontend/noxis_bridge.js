(() => {
  'use strict';

  const state = {
    settings: {}, sessions: [], status: {}, contacts: [], authEpoch:0, logoutMessage:'', reauthRequired:false,
    peer: '', peerName: '', 
    globalTimer: null, transportTimer: null, heartbeatTimer: null,
    transportPollBusy: false, heartbeatBusy: false,
    chatSyncBusy: false, globalSyncBusy: false, lastGlobalSync: 0,
    renderedIds: new Set(), manualDecrypt: new Map(), sessionInfo: null, sessionError: '', sessionSwitching: false,
    transports: {primary:'telegram', telegram:{} }, accountInfo: {}, routeAccount: null,
    lastChatActivity: 0, chatErrorStreak: 0, pendingAttachments: [],
  };

  const $ = (selector, root = document) => root.querySelector(selector);
  const esc = (value) => String(value ?? '').replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
  const jsarg = (value) => esc(JSON.stringify(String(value ?? '')));
  const initials = (name) => String(name || 'N').trim().split(/\s+/).slice(0, 2).map(x => x[0] || '').join('').toUpperCase() || 'N';

  function notify(message, bad = false) {
    if (typeof window.toast === 'function') {
      try { window.toast(String(message), bad); return; } catch (_) {}
    }
    console[bad ? 'error' : 'log']('[NØXIS]', message);
  }

  async function request(url, options = {}) {
    const requestEpoch=state.authEpoch;
    const fetcher = typeof window.noxisLocalFetch === 'function' ? window.noxisLocalFetch : window.fetch.bind(window);
    const response = await fetcher(url, {credentials: 'same-origin', cache: 'no-store', ...options});
    let data = {};
    try { data = await response.json(); }
    catch (_) { data = {ok: false, error: `HTTP ${response.status}`}; }
    if (!response.ok || data.ok === false) {
      const error = new Error(data.error || data.message || `HTTP ${response.status}`);
      if(requestEpoch===state.authEpoch && /invalid device credential/i.test(error.message)){
        state.reauthRequired=true;renderMessengerReadiness();
        error.message='Сессия устройства NOXIS устарела. Нажмите «Переавторизация» для повторной проверки через Telegram.';
      }
      error.status = response.status;
      error.data = data;
      throw error;
    }
    return data;
  }

  const get = url => request(url);
  const post = (url, payload = {}) => request(url, {
    method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(payload),
  });

  function section(title, subtitle, action = '') {
    return `<div class="section-head"><div><div class="eyebrow">NØXIS</div><h1>${esc(title)}</h1><p>${esc(subtitle)}</p></div><div class="section-actions">${action}</div></div>`;
  }

  function messengerView() {
    return `${section('NØXIS Messenger', 'Выберите контакт — чат откроется на всю рабочую область.')}<div id="nx-messenger-root" class="nx-page-root"><div class="nx-card nx-loading"><span class="nx-loader"></span>Загрузка…</div></div>`;
  }

  function updatesView() {
    return `${section('Обновления', 'Проверка новых версий NØXIS в GitHub Releases.')}<div id="nx-updates-root" class="nx-page-root"><div class="nx-card nx-loading"><span class="nx-loader"></span>Загрузка…</div></div>`;
  }

  function go(route) { if (typeof window.routeTo === 'function') window.routeTo(route); }

  function configIssueHtml(kind) {
    if (kind === 'bot') return `<div class="nx-notice"><b>Нужно завершить настройку</b><span>Укажите бота NØXIS в общих настройках приложения.</span><button class="nx-btn secondary" data-go="settings">Открыть настройки</button></div>`;
    if (kind === 'session') {
      const hasSessions = state.sessions.length > 0;
      return `<div class="nx-notice"><b>${hasSessions ? 'Не выбрана основная Telegram-сессия' : 'Нужен вход в Telegram'}</b><span>${hasSessions ? 'Выберите основную сессию в настройках приложения.' : 'Войдите в Telegram, после чего вернитесь сюда.'}</span><button class="nx-btn secondary" data-go="${hasSessions ? 'settings' : 'telegram-sessions'}">${hasSessions ? 'Открыть настройки' : 'Перейти ко входу'}</button></div>`;
    }
    return '';
  }

  function bindRouteButtons(root = document) {
    root.querySelectorAll('[data-go]').forEach(button => button.addEventListener('click', () => go(button.dataset.go || 'home')));
  }

  async function enterMessenger() {
    stopMessengerRefresh();
    const root = $('#nx-messenger-root');
    if (!root) return;
    root.innerHTML = '<div class="nx-card nx-loading"><span class="nx-loader"></span>Проверяю доступ…</div>';
    try {
      // The application PIN/biometric gate is the local protection layer. This
      // request only issues the short-lived localhost API cookie used by NØXIS UI.
      await get('/api/noxis/bridge/auth/status');
      await loadMessenger(root);
    } catch (error) {
      root.innerHTML = `<div class="nx-card"><div class="nx-error">${esc(error.message)}</div></div>`;
    }
  }

  function activeTransport() {
    return 'telegram';
  }

  function activeTransportSession(transport = activeTransport()) {
    return transport === 'telegram' ? String(state.settings.session || '').trim() : '';
  }

  async function refreshRouteAccount() {
    const epoch=state.authEpoch;const transport = activeTransport();
    const session = activeTransportSession(transport);
    try {
      const result = await get(`/api/noxis/account/route-info?transport=${encodeURIComponent(transport)}&session=${encodeURIComponent(session)}`);
      if(epoch!==state.authEpoch)return state.routeAccount;state.routeAccount = {...result, error: ''};
    } catch (error) {
      if(epoch!==state.authEpoch)return state.routeAccount;state.routeAccount = {ok:false, linked:false, account:{}, transport, error:String(error.message || 'Transport identity lookup failed.')};
    }
    return state.routeAccount;
  }

  async function loadMessenger(root) {
    const [statusResult, sessionsResult, contactsResult, transportResult] = await Promise.all([
      get('/api/noxis/bridge/status'), get('/api/noxis/bridge/sessions'), get('/api/noxis/bridge/contacts'), get('/api/noxis/transport/status'),
    ]);
    state.settings = statusResult.settings || sessionsResult.settings || {};
    state.sessions = sessionsResult.sessions || [];
    state.status = statusResult.status || {}; state.sessionInfo = null; state.sessionError = ''; state.sessionSwitching = false;
    state.transports = transportResult.transports || {primary: state.settings.transport_primary || 'telegram', telegram:{} };
    state.settings.transport_primary = state.transports.primary || state.settings.transport_primary || 'telegram';
    state.contacts = contactsResult.contacts || [];
    state.renderedIds = new Set();
    state.routeAccount={linked:false,error:'Проверяю привязку выбранного Telegram-аккаунта…'};

    root.innerHTML = `<div id="nx-messenger-shell" class="nx-messenger-shell nx-rise">
      <div class="nx-side-stack nx-messenger-list">
        <div class="nx-card nx-profile-card">
          <div class="nx-row nx-between"><div><div class="nx-mini-label">NØXIS</div><h3>Messenger</h3></div><button class="nx-icon-action" data-go="settings" title="Настройки транспорта">⚙</button></div>
          <div id="nx-m-profile"></div>
          <div id="nx-m-transport-status" class="nx-muted"></div>
          <div id="nx-m-ready"></div>
          <div class="nx-row"><button id="nx-m-reauthorize" class="nx-btn secondary">Переавторизация через Telegram</button></div><div class="nx-account-actions"><button id="nx-m-devices" class="nx-btn secondary">Устройства</button><button id="nx-m-full-sync" class="nx-btn secondary">Полная синхронизация</button><button id="nx-m-account-logout" class="nx-btn secondary">Выйти из NØXIS</button><button id="nx-m-delete" class="nx-btn danger-soft">Удалить аккаунт</button></div>
        </div>
        <div class="nx-card nx-contacts-card"><div class="nx-row nx-between"><h3>Контакты</h3><span id="nx-m-contact-count" class="nx-count"></span></div>
          <div class="nx-row"><input id="nx-m-contact-code" class="nx-input" placeholder="Код приглашения"><button id="nx-m-add" class="nx-btn secondary compact">Добавить</button></div>
          <div id="nx-m-contacts" class="nx-contact-list"></div>
        </div>
      </div>
      <div class="nx-card nx-chat">
        <div class="nx-chat-head"><button id="nx-m-back" class="nx-icon-action nx-chat-back" title="К контактам">←</button><div id="nx-m-chat-title" class="nx-chat-title"><span class="nx-chat-avatar">◆</span><div><b>Выберите контакт</b><small>Откройте контакт из списка</small></div></div><div id="nx-m-live" class="nx-live"><i></i><span>Готово</span></div></div>
        <div id="nx-m-messages" class="nx-messages"><div class="nx-chat-empty"><span>◆</span><b>NØXIS Messenger</b><small>Выберите контакт, чтобы открыть переписку.</small></div></div>
        <div id="nx-m-attach-tray" class="nx-attach-tray"></div><div class="nx-compose"><input id="nx-m-file" type="file" multiple hidden><input id="nx-m-image" type="file" accept="image/*" multiple hidden><div class="nx-compose-row"><button id="nx-m-file-btn" class="nx-icon-action" title="Прикрепить файл">📎</button><button id="nx-m-image-btn" class="nx-icon-action" title="Прикрепить изображение">▧</button><textarea id="nx-m-message" class="nx-textarea" placeholder="Сообщение…"></textarea><label class="nx-crypto-toggle" title="Отправить текст как ZTMSG5"><input id="nx-m-encrypt" type="checkbox"><span>🔐</span></label><button id="nx-m-send" class="nx-btn nx-send-btn">Отправить</button></div></div>
      </div>
    </div>`;

    bindRouteButtons(root);
    renderMessengerReadiness(); renderContacts();
    $('#nx-m-devices')?.addEventListener('click', showNoxisDevices);
    $('#nx-m-account-logout')?.addEventListener('click', logoutNoxisAccount);
    $('#nx-m-reauthorize')?.addEventListener('click', showReauthorization);
    $('#nx-m-back')?.addEventListener('click', backToContacts);
    $('#nx-m-add')?.addEventListener('click', addContact);
    $('#nx-m-send')?.addEventListener('click', sendMessage); $('#nx-m-file-btn')?.addEventListener('click',()=>$('#nx-m-file')?.click()); $('#nx-m-image-btn')?.addEventListener('click',()=>$('#nx-m-image')?.click()); $('#nx-m-file')?.addEventListener('change',e=>queueAttachments(e.target.files)); $('#nx-m-image')?.addEventListener('change',e=>queueAttachments(e.target.files));
    $('#nx-m-full-sync')?.addEventListener('click', runFullSync);
    $('#nx-m-delete')?.addEventListener('click', showDeleteAccountConfirm);
    $('#nx-m-message')?.addEventListener('keydown', event => { state.lastChatActivity = Date.now(); if (event.key === 'Enter' && !event.shiftKey) { event.preventDefault(); sendMessage(); } });
    $('#nx-m-message')?.addEventListener('input', () => { state.lastChatActivity = Date.now(); });
    if (state.status.registered) startMessengerRefresh(); else stopMessengerRefresh();
    refreshRouteAccount().then(()=>renderMessengerReadiness());
  }

  function transportHealthLabel(item = {}) {
    const health = String(item.health || item.state || 'OFFLINE').toUpperCase();
    const rtt = Number(item.rtt_ms || 0);
    return `${health}${rtt > 0 ? ` · ${rtt} ms` : ''}`;
  }

  function transportTitle(value) { return 'Telegram'; }

  function renderMessengerReadiness() {
    const ready = $('#nx-m-ready'); const profile = $('#nx-m-profile'); const transportBox = $('#nx-m-transport-status');
    if (!ready || !profile) return;
    const primary = activeTransport();
    const tg = state.transports.telegram || {};
    const primaryState = tg;
    const primaryHealth = String(primaryState.health || primaryState.state || 'OFFLINE').toUpperCase();
    if (transportBox) transportBox.innerHTML = `<div class="nx-primary-transport"><b>Telegram</b><small>${esc(transportHealthLabel(tg))}</small></div>`;

    const accountButtons = [$('#nx-m-devices'), $('#nx-m-full-sync'), $('#nx-m-account-logout'), $('#nx-m-delete')].filter(Boolean);
    const shell = $('#nx-messenger-shell');
    shell?.classList.toggle('auth-required', !state.status.registered);
    ready.innerHTML = state.logoutMessage ? `<div class="nx-notice" role="status">${esc(state.logoutMessage)}</div>` : '';
    if(state.reauthRequired)ready.innerHTML+='<div class="nx-notice"><b>Нужна переавторизация устройства</b><span>Проверьте выбранный Telegram-аккаунт и нажмите «Переавторизация». Ключи и переписки сохранятся.</span></div>';

    if (primaryHealth !== 'CONNECTED') {
      const detail = String(primaryState.detail || primaryState.session_state?.state || 'Транспорт недоступен.');
      ready.innerHTML += `<div class="nx-notice"><b>Telegram недоступен</b><span>${esc(detail)}</span><button class="nx-btn secondary" data-go="telegram-sessions">Сессии и вход</button></div>`;
    }

    if (!state.status.registered) {
      accountButtons.forEach(x => { x.disabled = true; });
      const route = state.routeAccount || {linked:false, account:{}, transport:primary, error:'Не удалось определить transport-сессию.'};
      const account = route.account && typeof route.account === 'object' ? route.account : {};
      const via = transportTitle(route.transport || primary);
      const routeName = String(state.settings.session || '').trim();

      if (route.error) {
        profile.innerHTML = `<div class="nx-notice"><b>Вход в NØXIS через ${esc(via)}</b><span>${esc(route.error)}</span></div><button class="nx-btn secondary" data-go="telegram-sessions">Открыть «Сессии и вход»</button>`;
      } else if (route.linked && account.password_configured !== false && !account.legacy) {
        profile.innerHTML = `<div class="nx-muted">Вы входите в NØXIS-аккаунт</div><div class="nx-state ok"><div class="nx-state-orb">◆</div><div><b>${esc(account.display_name || 'NØXIS')}</b><span>${esc(account.user_id || '')} · через ${esc(via)}${routeName ? ` · ${esc(routeName)}` : ''}</span></div></div><label class="nx-field">Пароль NØXIS</label><input id="nx-route-password" class="nx-input" type="password" autocomplete="current-password" autofocus><div class="nx-row"><button id="nx-route-login" class="nx-btn">Войти в Messenger</button><button class="nx-btn secondary" data-go="telegram-sessions">Сменить аккаунт</button></div><div id="nx-route-auth-error" class="nx-error"></div>`;
        $('#nx-route-login')?.addEventListener('click', submitRouteLogin);
        $('#nx-route-password')?.addEventListener('keydown', e => { if (e.key === 'Enter') submitRouteLogin(); });
      } else if (route.linked) {
        profile.innerHTML = `<div class="nx-notice"><b>Миграция старого NØXIS</b><span>${esc(via)} уже привязан к ${esc(account.user_id || 'legacy account')}. Задайте пароль NØXIS — этот же пароль будет использоваться при последующих входах в Messenger.</span></div><label class="nx-field">Имя в Messenger</label><input id="nx-route-name" class="nx-input" value="${esc(account.display_name || state.settings.display_name || 'NØXIS User')}"><label class="nx-field">Новый пароль NØXIS</label><input id="nx-route-password" class="nx-input" type="password" autocomplete="new-password"><label class="nx-field">Повторите пароль</label><input id="nx-route-confirm" class="nx-input" type="password" autocomplete="new-password"><div class="nx-row"><button id="nx-route-legacy" class="nx-btn">Завершить миграцию</button><button class="nx-btn secondary" data-go="telegram-sessions">Сменить аккаунт</button></div><div id="nx-route-auth-error" class="nx-error"></div>`;
        $('#nx-route-legacy')?.addEventListener('click', submitRouteLegacySetup);
      } else {
        profile.innerHTML = `<div class="nx-notice"><b>Новая NØXIS-привязка через ${esc(via)}</b><span>Эта ${esc(via)}-сессия ещё не связана с NØXIS. Будет создан постоянный NX-ID, а текущая transport-сессия станет одним из способов входа. Заданный пароль затем используется для входа в Messenger.</span></div><label class="nx-field">Имя в Messenger</label><input id="nx-route-name" class="nx-input" value="${esc(state.settings.display_name || 'NØXIS User')}"><label class="nx-field">Новый пароль NØXIS</label><input id="nx-route-password" class="nx-input" type="password" autocomplete="new-password"><label class="nx-field">Повторите пароль</label><input id="nx-route-confirm" class="nx-input" type="password" autocomplete="new-password"><div class="nx-row"><button id="nx-route-register" class="nx-btn">Создать NØXIS</button><button class="nx-btn secondary" data-go="telegram-sessions">Сменить аккаунт</button></div><div id="nx-route-auth-error" class="nx-error"></div>`;
        $('#nx-route-register')?.addEventListener('click', submitRouteRegister);
      }
      bindRouteButtons(profile);
    } else {
      accountButtons.forEach(x => { x.disabled = false; });
      if ($('#nx-m-full-sync')) $('#nx-m-full-sync').disabled = primaryHealth !== 'CONNECTED';
      profile.innerHTML = `<div class="nx-state ok"><div class="nx-state-orb">◆</div><div><b>${esc(state.status.display_name || 'NØXIS User')}</b><span>${esc(state.status.user_id || '')}</span></div></div><label class="nx-field">Ваш код приглашения</label><div class="nx-code">${esc(state.status.invite_code || '—')}</div><div class="nx-muted">Telegram — привязанные способы входа. Отдельного логина нет.</div>`;
    }

    bindRouteButtons(ready);
    $('#nx-m-stay-primary')?.addEventListener('click', event => event.currentTarget?.closest('.nx-failover-actions')?.remove());
  }

  async function refreshTransportState() {
    try {
      const result = await get('/api/noxis/transport/status');
      state.transports = result.transports || state.transports;
      state.settings.transport_primary = state.transports.primary || state.settings.transport_primary;
      if (!state.status.registered) await refreshRouteAccount();
      renderMessengerReadiness();
    } catch (_) {}
  }

  function routeAuthPayload() {
    return {transport: activeTransport(), session: activeTransportSession()};
  }

  function routePasswordPair() {
    const password = String($('#nx-route-password')?.value || '');
    const confirm = String($('#nx-route-confirm')?.value || '');
    return {password, confirm};
  }

  function clearRouteSecrets() {
    const p = $('#nx-route-password'); const c = $('#nx-route-confirm');
    if (p) p.value = ''; if (c) c.value = '';
  }

  function setRouteAuthError(message = '') {
    const box = $('#nx-route-auth-error'); if (box) box.textContent = String(message || '');
  }

  async function finishRouteAuth(endpoint, payload, successText) {
    const epoch=++state.authEpoch;
    try {
      setRouteAuthError('');
      const result = await post(endpoint, {...routeAuthPayload(), ...payload});
      if(epoch!==state.authEpoch)return;
      clearRouteSecrets();
      state.status = result.status || state.status;
      state.routeAccount = result.route || state.routeAccount;
      state.logoutMessage='';state.reauthRequired=false;
      const contacts = await get('/api/noxis/bridge/contacts').catch(() => ({contacts:[]}));
      if(epoch!==state.authEpoch)return;
      state.contacts = contacts.contacts || [];
      renderContacts(); renderMessengerReadiness();
      if (state.status.registered) startMessengerRefresh();
      notify(successText);
    } catch (error) {
      clearRouteSecrets(); setRouteAuthError(error.message); notify(error.message, true);
    }
  }

  async function submitRouteLogin() {
    const password = String($('#nx-route-password')?.value || '');
    if (!password) return setRouteAuthError('Введите пароль NØXIS.');
    await finishRouteAuth('/api/noxis/account/login', {password}, 'Вход в NØXIS выполнен.');
  }

  async function submitRouteRegister() {
    const {password, confirm} = routePasswordPair();
    const displayName = String($('#nx-route-name')?.value || '').trim();
    if (password.length < 8) return setRouteAuthError('Пароль должен содержать минимум 8 символов.');
    if (password !== confirm) return setRouteAuthError('Пароли не совпадают.');
    await finishRouteAuth('/api/noxis/account/register', {password, display_name: displayName}, 'NØXIS создан и привязан к текущей transport-сессии.');
  }

  async function submitRouteLegacySetup() {
    const {password, confirm} = routePasswordPair();
    const displayName = String($('#nx-route-name')?.value || '').trim();
    if (password.length < 8) return setRouteAuthError('Пароль должен содержать минимум 8 символов.');
    if (password !== confirm) return setRouteAuthError('Пароли не совпадают.');
    await finishRouteAuth('/api/noxis/account/claim-legacy', {password, display_name: displayName}, 'Миграция завершена. Теперь для этой Telegram-сессии нужен только пароль NØXIS.');
  }

  async function selectNoxisTransport(transport) {
    try {
      const result = await post('/api/noxis/transport/select', {transport});
      state.settings = result.settings || state.settings; state.transports.primary = transport;
      await refreshTransportState(); await refreshRouteAccount(); renderMessengerReadiness();
      notify(`Основной транспорт переключён на ${transportTitle(transport)}.`);
    } catch (error) { notify(error.message, true); }
  }

  function showReauthorization() {
    const root=$('#modalRoot');if(!root)return;
    root.innerHTML=`<div class="nx-modal"><form class="nx-confirm nx-rise" id="nx-reauth-form"><h2>Переавторизация через Telegram</h2><p class="nx-muted">Сервер заново определит ваш NOXIS-аккаунт через выбранную сессию Telegram и выдаст новую сессию устройства. Переписки и ключи шифрования сохранятся.</p><label class="nx-field" for="nx-reauth-session">Telegram-аккаунт</label><select id="nx-reauth-session" class="nx-input" required>${state.sessions.map(row=>{const name=typeof row==='string'?row:String(row.name||row.session||'');return `<option value="${esc(name)}" ${name===activeTransportSession()?'selected':''}>${esc(name)}</option>`;}).join('')}</select><label class="nx-field" for="nx-reauth-password">Пароль NOXIS</label><input id="nx-reauth-password" class="nx-input" type="password" autocomplete="current-password" required><div id="nx-reauth-error" class="nx-error" role="alert"></div><div class="nx-row"><button id="nx-reauth-submit" class="nx-btn" type="submit">Проверить на сервере</button><button id="nx-reauth-cancel" class="nx-btn secondary" type="button">Отмена</button></div></form></div>`;
    $('#nx-reauth-cancel').onclick=()=>root.replaceChildren();
    $('#nx-reauth-form').onsubmit=async event=>{
      event.preventDefault();const button=$('#nx-reauth-submit'),input=$('#nx-reauth-password'),error=$('#nx-reauth-error');
      const session=$('#nx-reauth-session').value;if(!session){error.textContent='Выберите Telegram-аккаунт.';return;}
      button.disabled=true;button.textContent='Проверка Telegram и сервера…';error.textContent='';
      const epoch=++state.authEpoch;stopMessengerRefresh();
      try{
        const result=await post('/api/noxis/account/reauthorize',{session,password:input.value});
        if(epoch!==state.authEpoch)return;
        input.value='';state.status=result.status||{};state.routeAccount=result.route||null;state.settings.session=session;state.logoutMessage='';state.reauthRequired=false;
        root.replaceChildren();renderMessengerReadiness();renderContacts();startMessengerRefresh();
        notify('Аккаунт проверен сервером. Сессия устройства обновлена.');
        refreshMessenger(false);
      }catch(e){input.value='';error.textContent=e.message;if(state.status.registered)startMessengerRefresh();}
      finally{button.disabled=false;button.textContent='Проверить на сервере';}
    };
  }

  async function logoutNoxisAccount() {
    const button=$('#nx-m-account-logout');if(button)button.disabled=true;
    const epoch=++state.authEpoch;stopMessengerRefresh();
    try {
      const result=await post('/api/noxis/account/logout', {transport:activeTransport()});
      if(epoch!==state.authEpoch)return;
      state.status = {registered:false}; state.contacts = [];state.peer='';state.pendingAttachments=[];state.renderedIds.clear();
      state.reauthRequired=false;
      state.logoutMessage='Вы вышли на этом устройстве. Проверяю отзыв серверной сессии…';
      $('#nx-m-messages')?.replaceChildren();renderAttachmentTray();renderContacts();renderMessengerReadiness();
      notify('Выход на устройстве выполнен.');
      refreshRouteAccount().then(()=>{if(epoch===state.authEpoch)renderMessengerReadiness();});
      if(!result.revocation_job){state.logoutMessage='Выход выполнен. Активной сессии устройства не было.';renderMessengerReadiness();return;}
      for(let attempt=0;attempt<12;attempt++){
        await new Promise(resolve=>setTimeout(resolve,1600));if(epoch!==state.authEpoch)return;
        const status=await post('/api/noxis/account/logout-status',{job_id:result.revocation_job});if(epoch!==state.authEpoch)return;
        if(status.job.state==='pending')continue;
        state.logoutMessage=status.job.server_revoked?'Выход выполнен. Сервер подтвердил отзыв сессии.':status.job.state==='inactive'?'Выход выполнен. Прежние данные устройства уже недействительны.':'Локальный выход выполнен. Сервер не подтвердил отзыв сессии: проверьте подключение.';
        renderMessengerReadiness();return;
      }
      state.logoutMessage='Локальный выход выполнен. Подтверждение сервера ещё не получено.';renderMessengerReadiness();
    } catch (error) {notify(error.message,true);if(state.status.registered)startMessengerRefresh();}
    finally{if(button.isConnected)button.disabled=!state.status.registered;}
  }

  async function showNoxisDevices() {
    const modalRoot=$('#modalRoot'); if(!modalRoot)return;
    try { const result=await post('/api/noxis/account/devices',{}); const devices=Array.isArray(result.devices)?result.devices:[]; modalRoot.innerHTML=`<div class="nx-modal"><div class="nx-confirm nx-rise"><h2>Устройства NØXIS</h2><div id="nx-device-list">${devices.map(d=>`<div class="nx-row nx-between"><div><b>${esc(d.label||d.platform||'Device')}</b><small>${esc(d.device_id||'')} · ${esc(d.transport||d.last_transport||'')}</small></div><button class="nx-btn danger-soft compact" data-revoke="${esc(d.device_id||'')}">Отозвать</button></div>`).join('')||'<span class="nx-muted">Нет активных устройств.</span>'}</div><button id="nx-device-close" class="nx-btn secondary">Закрыть</button></div></div>`; $('#nx-device-close')?.addEventListener('click',()=>modalRoot.innerHTML=''); modalRoot.querySelectorAll('[data-revoke]').forEach(btn=>btn.addEventListener('click',async()=>{try{await post('/api/noxis/account/device/revoke',{device_id:btn.dataset.revoke||''});btn.closest('.nx-row')?.remove();}catch(error){notify(error.message,true);}})); }
    catch(error){notify(error.message,true);}
  }

  function renderContacts() {
    const root = $('#nx-m-contacts'); const count = $('#nx-m-contact-count'); if (!root) return;
    if (count) count.textContent = String(state.contacts.length || 0);
    root.innerHTML = '';
    if (!state.contacts.length) { root.innerHTML = '<div class="nx-muted nx-empty-small">Контактов пока нет.</div>'; return; }
    state.contacts.forEach(contact => {
      const name = contact.display_name || 'Контакт';
      const button = document.createElement('button');
      button.className = 'nx-contact' + (state.peer === String(contact.user_id) ? ' active' : '');
      button.innerHTML = `<span class="nx-contact-avatar">${esc(initials(name))}</span><span><b>${esc(name)}</b><small>Открыть чат</small></span><i>›</i>`;
      button.addEventListener('click', () => selectContact(contact)); root.appendChild(button);
    });
  }

  async function addContact() {
    const input = $('#nx-m-contact-code'); const code = String(input?.value || '').trim(); if (!code) return;
    try { const result = await post('/api/noxis/bridge/contact/add', {invite_code: code}); state.contacts = result.contacts || state.contacts; if (input) input.value = ''; renderContacts(); notify('Контакт добавлен.'); }
    catch (error) { notify(error.message, true); }
  }

  function backToContacts() {
    $('#nx-messenger-shell')?.classList.remove('chat-open');
    window.setMessengerFocus?.(false);
  }

  async function selectContact(contact) {
    setTimeout(renderAttachmentTray, 100);
    state.peer = String(contact.user_id || ''); state.peerName = String(contact.display_name || 'Контакт'); state.renderedIds = new Set(); state.lastChatActivity = Date.now(); state.chatErrorStreak = 0; renderContacts();
    const title = $('#nx-m-chat-title');
    if (title) title.innerHTML = `<span class="nx-chat-avatar">${esc(initials(state.peerName))}</span><div><b>${esc(state.peerName)}</b><small>Защищённый чат</small></div>`;
    $('#nx-messenger-shell')?.classList.add('chat-open');
    window.setMessengerFocus?.(true);
    await loadHistory(false); await syncActiveChat(false);
    try { await post('/api/noxis/bridge/chat/read', {peer_uid: state.peer}); } catch (_) {}
    $('#nx-m-message')?.focus();
  }

  function effectiveMessage(message) {
    const id = String(message?.object_id || '');
    const override = id ? state.manualDecrypt.get(id) : null;
    return override ? {...message, ...override, text: override.display_text || override.text || ''} : message;
  }

  function showMessageDecrypt(message) {
    const raw = String(message?.raw_text || '');
    const objectId = String(message?.object_id || '');
    if (!raw || !objectId) return;
    const modalRoot = $('#modalRoot'); if (!modalRoot) return;
    modalRoot.innerHTML = `<div class="nx-modal"><div class="nx-confirm nx-rise"><div class="nx-auth-mark">🔐</div><h2>Расшифровать сообщение</h2><p class="nx-muted">Ключ применяется только к этому сообщению и не сохраняется в настройках.</p><label class="nx-field">ZeroTrace ключ</label><input id="nx-msg-decrypt-key" class="nx-input" type="password" autocomplete="off" spellcheck="false" placeholder="64 hex символа"><div id="nx-msg-decrypt-error" class="nx-error"></div><div class="nx-confirm-actions"><button id="nx-msg-decrypt-cancel" class="nx-btn secondary">Отмена</button><button id="nx-msg-decrypt-submit" class="nx-btn">Расшифровать</button></div></div></div>`;
    const close = () => { modalRoot.innerHTML = ''; };
    $('#nx-msg-decrypt-cancel')?.addEventListener('click', close);
    const submit = async () => {
      const keyInput = $('#nx-msg-decrypt-key'); const submitButton = $('#nx-msg-decrypt-submit'); const error = $('#nx-msg-decrypt-error');
      const key = String(keyInput?.value || '').trim(); if (!key) { if (error) error.textContent = 'Введите ZeroTrace ключ.'; return; }
      if (submitButton) submitButton.disabled = true; if (error) error.textContent = '';
      try {
        const result = await post('/api/noxis/ztmsg/decrypt', {text: raw, key});
        const model = result.message || {};
        state.manualDecrypt.set(objectId, model);
        if (keyInput) keyInput.value = '';
        close(); await loadHistory(false);
      } catch (e) {
        if (keyInput) keyInput.value = '';
        if (error) error.textContent = e.message || 'Не удалось расшифровать сообщение. Проверьте ключ.';
        if (submitButton) submitButton.disabled = false;
      }
    };
    $('#nx-msg-decrypt-submit')?.addEventListener('click', submit);
    $('#nx-msg-decrypt-key')?.addEventListener('keydown', event => { if (event.key === 'Enter') { event.preventDefault(); submit(); } });
    setTimeout(() => $('#nx-msg-decrypt-key')?.focus(), 40);
  }

  function fmtSize(n){n=Number(n||0);const u=['B','KiB','MiB','GiB'];let i=0;while(n>=1024&&i<u.length-1){n/=1024;i++;}return `${i?n.toFixed(1):Math.round(n)} ${u[i]}`;}
  function queueAttachments(files){const list=[...(files||[])];for(const file of list){if(state.pendingAttachments.length>=4){notify('Не более 4 вложений в одном сообщении.',true);break;}state.pendingAttachments.push(file);}renderAttachmentTray();const a=$('#nx-m-file'),b=$('#nx-m-image');if(a)a.value='';if(b)b.value='';}
  function renderAttachmentTray(){const root=$('#nx-m-attach-tray');if(!root)return;root.innerHTML=state.pendingAttachments.map((f,i)=>`<div class="nx-attach-chip"><span>${String(f.type||'').startsWith('image/')?'▧':'▰'}</span><div><b>${esc(f.name)}</b><small>${fmtSize(f.size)}</small></div><button type="button" data-rm="${i}">×</button></div>`).join('');root.querySelectorAll('[data-rm]').forEach(b=>b.addEventListener('click',()=>{state.pendingAttachments.splice(Number(b.dataset.rm),1);renderAttachmentTray();}));}

  function renderMessages(messages, animateNew = true) {
    const root = $('#nx-m-messages'); if (!root) return;
    const atBottom = root.scrollHeight - root.scrollTop - root.clientHeight < 80;
    const previous = state.renderedIds; const next = new Set(); root.innerHTML = '';
    const ordered = [...(messages || [])];
    if (!ordered.length) { root.innerHTML = '<div class="nx-chat-empty"><span>◇</span><b>Здесь пока тихо</b><small>Отправьте первое сообщение.</small></div>'; state.renderedIds = next; return; }
    for (const rawMessage of ordered) {
      const message = effectiveMessage(rawMessage);
      const id = String(message.object_id || ''); if (id) next.add(id);
      const item = document.createElement('div');
      item.className = 'nx-msg ' + (message.direction === 'out' ? 'out' : 'in') + (animateNew && id && !previous.has(id) ? ' fresh' : '') + (message.is_encrypted ? ' encrypted' : '');
      if (message.is_encrypted && message.needs_key && !message.decrypted) {
        const card = document.createElement('div'); card.className = 'nx-encrypted-card';
        const head = document.createElement('div'); head.className = 'nx-encrypted-title'; head.textContent = '🔐 Зашифрованное сообщение';
        const tag = document.createElement('div'); tag.className = 'nx-encrypted-tag'; tag.textContent = 'ZTMSG5';
        const action = document.createElement('button'); action.className = 'nx-btn secondary compact'; action.textContent = 'Расшифровать';
        action.addEventListener('click', () => showMessageDecrypt(rawMessage));
        card.append(head, tag, action); item.appendChild(card);
      } else {
        const text = document.createElement('div'); text.className = 'nx-msg-text'; text.textContent = message.display_text || message.text || '';
        item.appendChild(text);
        if (message.is_encrypted && message.decrypted) {
          const lock = document.createElement('div'); lock.className = 'nx-decrypted-mark'; lock.textContent = '🔐 Расшифровано'; item.appendChild(lock);
        }
      }
      const attachments=Array.isArray(message.attachments)?message.attachments:[];
      if(attachments.length){const wrap=document.createElement('div');wrap.className='nx-msg-attachments';for(const a of attachments){const href=`/api/noxis/bridge/attachment?object_id=${encodeURIComponent(id)}&index=${encodeURIComponent(a.index||0)}`;const card=document.createElement('a');card.className='nx-msg-file';card.href=href+'&download=1';if(String(a.mime||'').startsWith('image/')&&a.available){const img=document.createElement('img');img.src=href;img.alt=String(a.name||'image');card.appendChild(img);}const info=document.createElement('div');info.innerHTML=`<b>${esc(a.name||'Файл')}</b><small>${esc(String(a.mime||'файл'))} · ${fmtSize(a.size||0)}${a.available?'':' · недоступен локально'}</small>`;card.appendChild(info);wrap.appendChild(card);}item.appendChild(wrap);}
      const meta = document.createElement('div'); meta.className = 'nx-msg-meta';
      const dt = new Date((Number(message.created_at) || 0) * 1000);
      meta.textContent = Number.isFinite(dt.getTime()) ? dt.toLocaleString() : '';
      item.append(meta); root.appendChild(item);
    }
    state.renderedIds = next;
    if (atBottom || !previous.size) root.scrollTop = root.scrollHeight;
  }

  async function loadHistory(animateNew = true) {
    if (!state.peer) return;
    try { const result = await get(`/api/noxis/bridge/history?peer=${encodeURIComponent(state.peer)}&limit=600`); renderMessages(result.messages || [], animateNew); }
    catch (error) { if (error.status === 423) enterMessenger(); else notify(error.message, true); }
  }

  async function sendMessage() {
    if (!state.peer) { notify('Сначала выберите контакт.', true); return; }
    const input = $('#nx-m-message'); const button = $('#nx-m-send'); const text = String(input?.value || '').trim(); if (!text && !state.pendingAttachments.length) return;
    if (input) input.disabled = true; if (button) button.disabled = true; setLive('Отправляю…', 'busy');
    try {
      const pending=[...state.pendingAttachments],total=pending.reduce((sum,f)=>sum+Number(f?.size||0),0);if(total>8*1024*1024)throw new Error('Вложения NØXIS Messenger ограничены 8 MiB на сообщение.');const attachments=[];for(let i=0;i<pending.length;i++){const f=pending[i];const up=await window.uploadFile(f,'bridge_attachment',pct=>setLive(`Загрузка ${i+1}/${pending.length}: ${pct}%`,'busy'));attachments.push({token:up.token,name:f.name,mime:f.type||'application/octet-stream',size:f.size});}
      const result = await post('/api/noxis/bridge/send', {peer_uid: state.peer, text, encrypt: !!$('#nx-m-encrypt')?.checked,attachments});
      if (input) input.value = ''; state.pendingAttachments=[];renderAttachmentTray(); state.lastChatActivity = Date.now(); state.chatErrorStreak = 0;
      if (Array.isArray(result.history)) renderMessages(result.history, true); else await loadHistory(true);
      setLive('Отправлено', 'ok');
    }
    catch (error) { notify(error.message, true); setLive('Ошибка', 'bad'); }
    finally { if (input) { input.disabled = false; input.focus(); } if (button) button.disabled = false; }
  }

  function setLive(text, mode = '') {
    const live = $('#nx-m-live'); if (!live) return;
    live.className = 'nx-live' + (mode ? ` ${mode}` : '');
    const label = $('span', live); if (label) label.textContent = text;
  }

  async function syncActiveChat(loud = false) {
    if (!state.status.registered || !state.peer || state.chatSyncBusy || document.hidden || location.hash !== '#noxis-messenger') return;
    const epoch=state.authEpoch;state.chatSyncBusy = true; setLive('Синхронизация…', 'busy');
    try {
      const result = await post('/api/noxis/bridge/chat/refresh', {peer_uid: state.peer});if(epoch!==state.authEpoch)return;
      if (Array.isArray(result.history)) renderMessages(result.history, true); else if (result.received) await loadHistory(true);
      if (result.received) state.lastChatActivity = Date.now();
      state.chatErrorStreak = 0;
      setLive(result.received ? `Новых: ${result.received}` : 'В сети', 'ok');
      if (loud) notify(result.received ? `Получено новых: ${result.received}` : 'Новых сообщений нет.');
      return Number(result.received || 0);
    } catch (error) {
      state.chatErrorStreak = Math.min(6, Number(state.chatErrorStreak || 0) + 1);
      if (error.status === 423) enterMessenger(); else { setLive('Нет связи', 'bad'); if (loud) notify(error.message, true); }
      return -1;
    } finally { state.chatSyncBusy = false; }
  }

  async function refreshMessenger(loud = false) {
    if (!state.status.registered || state.globalSyncBusy || document.hidden || location.hash !== '#noxis-messenger') return;
    const epoch=state.authEpoch;state.globalSyncBusy = true;
    try {
      const result = await post('/api/noxis/bridge/refresh', {});if(epoch!==state.authEpoch)return; state.lastGlobalSync = Date.now();
      state.status = result.status || state.status; state.contacts = result.contacts || state.contacts;
      renderMessengerReadiness(); renderContacts(); if (state.peer && result.received) await loadHistory(true);
      if (loud) notify(result.received ? `Получено новых: ${result.received}` : 'Синхронизация завершена.');
    } catch (error) { if (error.status === 423) enterMessenger(); else if (loud) notify(error.message, true); }
    finally { state.globalSyncBusy = false; }
  }

  async function runFullSync() {
    const epoch=state.authEpoch;
    const button = $('#nx-m-full-sync'); if (button) button.disabled = true; setLive('Полная синхронизация…', 'busy');
    try {
      const result = await post('/api/noxis/bridge/full-sync', {});if(epoch!==state.authEpoch)return; state.status = result.status || state.status; state.contacts = result.contacts || state.contacts; state.lastGlobalSync = Date.now();
      renderMessengerReadiness(); renderContacts(); if (state.peer) await loadHistory(true); setLive('Готово', 'ok'); notify(`Полная синхронизация завершена. Получено: ${Number(result.received || 0)}.`);
    } catch (error) { setLive('Ошибка', 'bad'); notify(error.message, true); }
    finally { if (button) button.disabled = false; }
  }

  function showDeleteAccountConfirm() {
    const modalRoot = $('#modalRoot'); if (!modalRoot) return;
    modalRoot.innerHTML = `<div class="nx-modal"><div class="nx-confirm nx-rise"><div class="nx-auth-mark danger">×</div><h2>Удалить аккаунт NØXIS?</h2><p class="nx-muted">Будут удалены ваш Messenger-аккаунт и сохранённая история. Это действие нельзя отменить.</p><div class="nx-confirm-actions"><button id="nx-delete-cancel" class="nx-btn secondary">Отмена</button><button id="nx-delete-confirm" class="nx-btn danger-soft">Удалить</button></div></div></div>`;
    $('#nx-delete-cancel')?.addEventListener('click', () => { modalRoot.innerHTML = ''; });
    $('#nx-delete-confirm')?.addEventListener('click', async () => {
      const button = $('#nx-delete-confirm'); if (button) button.disabled = true;
      try { await post('/api/noxis/bridge/account/delete', {transport:state.settings.transport_primary||'telegram'}); modalRoot.innerHTML = ''; stopMessengerRefresh(); state.peer = ''; notify('Аккаунт NØXIS удалён.'); await enterMessenger(); }
      catch (error) { notify(error.message, true); if (button) button.disabled = false; }
    });
  }

  async function handleSharedLiveEvent(event) {
    const data = event?.detail || {};
    if (!data || !data.type) return;
    if (data.type === 'noxis_messenger_changed') {
      const eventPeer = String(data.peer_uid || '');
      // The backend live coordinator has already performed the authoritative
      // Telegram sync. Re-running refreshMessenger() here doubled transport
      // traffic for every wake-up hint. Only repaint local state in the UI.
      if (location.hash === '#noxis-messenger' && state.peer && (!eventPeer || eventPeer === state.peer)) await loadHistory(true);
      setLive('Live соединение', 'ok');
    } else if (data.type === 'telegram_live_connected') {
      setLive('Live соединение', 'ok');
    } else if (data.type === 'telegram_live_reconnecting' || data.type === 'telegram_live_disconnected') {
      setLive('Переподключение…', 'busy');
    }
  }

  window.addEventListener('noxis-live-event', handleSharedLiveEvent);

  async function pollSelectedTransport() {}

  async function sendPresenceHeartbeat(online = true) {
    if (state.heartbeatBusy || !state.status.registered) return;
    state.heartbeatBusy = true;
    try { await post('/api/noxis/transport/heartbeat', {online: Boolean(online)}); }
    catch (_) {}
    finally { state.heartbeatBusy = false; }
  }

  function startMessengerRefresh() {
    stopMessengerRefresh();
    state.globalTimer = setInterval(() => refreshMessenger(false), 15 * 60 * 1000);
    state.transportTimer = setInterval(() => pollSelectedTransport(), 4000);
    state.heartbeatTimer = setInterval(() => sendPresenceHeartbeat(true), 120000);
    sendPresenceHeartbeat(true);
    pollSelectedTransport();
    setLive('Live соединение', 'ok');
  }

  function stopMessengerRefresh() {
    if (state.globalTimer) clearInterval(state.globalTimer);
    if (state.transportTimer) clearInterval(state.transportTimer);
    if (state.heartbeatTimer) clearInterval(state.heartbeatTimer);
    state.globalTimer = null; state.transportTimer = null; state.heartbeatTimer = null;
    state.transportPollBusy = false; state.heartbeatBusy = false;
    state.chatSyncBusy = false; state.globalSyncBusy = false; state.chatErrorStreak = 0;
  }

  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && location.hash === '#noxis-messenger') {
      sendPresenceHeartbeat(true);
      pollSelectedTransport();
      if (state.peer) { state.lastChatActivity = Date.now(); syncActiveChat(false); }
    }
  });

  function enterUpdates() {
    const root = $('#nx-updates-root');
    if (!root) return;
    root.innerHTML = '<div class="nx-card nx-update-card"><button class="nx-btn" type="button">Проверить обновления</button><p class="nx-muted" role="status"></p><a class="nx-btn secondary" target="_blank" rel="noopener noreferrer" hidden>Открыть GitHub Releases</a></div>';
    const button = root.querySelector('button');
    const status = root.querySelector('[role="status"]');
    const link = root.querySelector('a');
    button.addEventListener('click', async () => {
      button.disabled = true;
      status.textContent = 'Проверяем GitHub…';
      try {
        const result = await post('/api/noxis/releases/check', {});
        if (!result.ok) throw new Error(result.error);
        link.href = result.url;
        link.hidden = false;
        status.textContent = result.available
          ? 'Доступна версия ' + result.latest + '. Установлена ' + result.current + '.'
          : result.latest
            ? 'Установлена актуальная версия ' + result.current + '.'
            : 'На GitHub пока нет опубликованных выпусков. Установлена ' + result.current + '.';
      } catch (error) {
        status.textContent = error.message;
      } finally {
        button.disabled = false;
      }
    });
  }

  function leave() { stopMessengerRefresh(); }
  window.NoxisBridgeUI = {messengerView, updatesView, enterMessenger, enterUpdates, leave, queueIntegrationAttachments:queueAttachments};
  if (location.hash === '#noxis-messenger' || location.hash === '#noxis-updates') setTimeout(() => { if (typeof window.routeTo === 'function') window.routeTo(location.hash.slice(1)); }, 0);
})();
