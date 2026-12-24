'use strict';

(() => {
  const lan = {
    status: null,
    peer: '',
    peerName: '',
    cursor: 0,
    messages: [],
    statusTimer: null,
    chatTimer: null,
    busy: false,
  };

  const q = (s, r=document) => r.querySelector(s);
  const e = v => typeof esc === 'function' ? esc(v) : String(v ?? '');
  const fmt = n => typeof fmtBytes === 'function' ? fmtBytes(n) : `${Number(n||0)} B`;

  function view() {
    return `${section('LAN Chat','Чаты и файлы между устройствами NØXIS в одной сети.')}
      <div class="lan-workbench">
        <aside class="lan-side">
          <div class="lan-identity-card panel">
            <div class="lan-id-orb">⌘</div>
            <div class="lan-id-main"><span>ВАШ NØXIS LAN ID</span><b id="lanOwnId">—</b><small id="lanOwnName">—</small></div>
            <div class="lan-id-actions"><button class="lan-icon-btn" onclick="NoxisLanUI.copyId()" title="Скопировать ID">⧉</button><button class="lan-icon-btn" onclick="NoxisLanUI.editName()" title="Изменить имя">✎</button></div>
          </div>
          <div class="panel lan-privacy-panel">
            <div class="lan-panel-title"><div><span>КОНФИДЕНЦИАЛЬНОСТЬ</span><b>Кто может связаться с вами</b></div><span class="lan-shield">◈</span></div>
            <div class="lan-policy-label">Сообщения</div>
            <div id="lanMessagePolicy" class="lan-policy-grid"></div>
            <div id="lanRequestPolicy" class="lan-request-policy"></div>
            <div id="lanBlocked" class="lan-blocked-list"></div>
          </div>
          <div id="lanRequests"></div>
          <div class="panel lan-list-panel">
            <div class="lan-panel-title"><div><span>ЧАТЫ</span><b>Контакты и недавние собеседники</b></div><button class="lan-icon-btn" onclick="NoxisLanUI.refresh(true)" title="Обновить">↻</button></div>
            <div id="lanContacts" class="lan-contact-list"></div>
          </div>
          <div class="panel lan-list-panel">
            <div class="lan-panel-title"><div><span>РЯДОМ</span><b>Устройства в этой сети</b></div><button class="btn small secondary" onclick="NoxisLanUI.discover()">Найти</button></div>
            <div id="lanNearby" class="lan-nearby-list"></div>
          </div>
        </aside>
        <section class="panel lan-chat-panel">
          <div id="lanChatHeader" class="lan-chat-header"></div>
          <div id="lanAiResult" class="lan-ai-result" hidden></div>
          <div id="lanMessages" class="lan-messages"></div>
          <div id="lanComposer" class="lan-composer"></div>
        </section>
      </div>`;
  }

  function emptyChat() {
    const messages=q('#lanMessages');
    if (messages) messages.innerHTML=`<div class="lan-chat-empty"><div class="lan-empty-orb">⌘</div><b>Выберите чат</b><span>Сообщения и файлы появятся здесь.</span></div>`;
    const header=q('#lanChatHeader');
    if (header) header.innerHTML=`<div class="lan-chat-title"><div class="lan-avatar">Ø</div><div><b>LAN Chat</b><span>Выберите собеседника слева</span></div></div><div class="lan-secure-pill">◆ Защищено</div>`;
    const composer=q('#lanComposer'); if (composer) composer.innerHTML='';
  }

  function initials(name, id='') {
    const value=String(name||id||'NX').trim();
    const parts=value.split(/\s+/).filter(Boolean);
    return (parts.length>1 ? parts.slice(0,2).map(x=>x[0]).join('') : value.slice(0,2)).toUpperCase();
  }

  function renderPrivacy(){
    const privacy=lan.status?.privacy||{};
    const policy=String(privacy.message_policy||'contacts');
    const modes=[['everyone','Все рядом'],['contacts','Только контакты'],['nobody','Никто']];
    const root=q('#lanMessagePolicy');
    if(root) root.innerHTML=modes.map(([key,label])=>`<button class="lan-policy-btn ${policy===key?'active':''}" onclick="NoxisLanUI.setPolicy('${key}')">${e(label)}</button>`).join('');
    const req=q('#lanRequestPolicy');
    if(req){
      const allowed=privacy.allow_contact_requests!==false;
      req.innerHTML=`<div><b>Запросы в контакты</b><small>${allowed?'Можно отправлять вам приглашения':'Новые приглашения отключены'}</small></div><button class="lan-toggle ${allowed?'on':''}" onclick="NoxisLanUI.toggleRequests()" aria-label="Переключить запросы"><i></i></button>`;
    }
    const blocked=Array.isArray(lan.status?.blocked)?lan.status.blocked:[];
    const blockedRoot=q('#lanBlocked');
    if(blockedRoot){
      blockedRoot.innerHTML=blocked.length?`<div class="lan-blocked-title">Заблокированы</div>${blocked.map(b=>`<div class="lan-blocked-row"><span class="lan-avatar tiny">${e(initials(b.display_name,b.lan_id))}</span><span><b>${e(b.display_name||b.lan_id)}</b><small>${e(b.lan_id)}</small></span><button class="btn tiny secondary" onclick="NoxisLanUI.unblock(${JSON.stringify(b.lan_id)})">Разблокировать</button></div>`).join('')}`:'';
    }
  }

  function renderStatus() {
    const st=lan.status||{};
    const ident=st.identity||{};
    if(q('#lanOwnId')) q('#lanOwnId').textContent=ident.lan_id||'—';
    if(q('#lanOwnName')) q('#lanOwnName').textContent=ident.display_name||'NØXIS Device';
    renderPrivacy();

    const requests=(st.requests||[]).filter(x=>x.direction==='incoming'&&x.status==='pending');
    const reqRoot=q('#lanRequests');
    if(reqRoot) reqRoot.innerHTML=requests.length?`<div class="panel lan-request-panel"><div class="lan-panel-title"><div><span>ЗАПРОСЫ</span><b>${requests.length} ${requests.length===1?'новый':'новых'}</b></div></div>${requests.map(r=>`<div class="lan-request"><div class="lan-avatar">${e(initials(r.display_name,r.lan_id))}</div><div><b>${e(r.display_name)}</b><small>${e(r.lan_id)}</small></div><button class="lan-accept" onclick="NoxisLanUI.respond(${JSON.stringify(r.request_id)},true)">✓</button><button class="lan-reject" onclick="NoxisLanUI.respond(${JSON.stringify(r.request_id)},false)">×</button></div>`).join('')}</div>`:'';

    const contacts=(st.contacts||[]).filter(c=>!c.blocked);
    const contactsRoot=q('#lanContacts');
    if(contactsRoot) contactsRoot.innerHTML=contacts.length?contacts.map(c=>`<button class="lan-contact ${lan.peer===c.lan_id?'active':''}" onclick="NoxisLanUI.openPeer(${JSON.stringify(c.lan_id)},${JSON.stringify(c.display_name)})"><span class="lan-avatar">${e(initials(c.display_name,c.lan_id))}</span><span class="lan-contact-copy"><b>${e(c.display_name)}</b><small>${c.contact?e(c.lan_id):`Не в контактах · ${e(c.lan_id)}`}</small></span><i class="lan-online ${c.online?'on':''}" title="${c.online?'В сети':'Не в сети'}"></i></button>`).join(''):`<div class="lan-mini-empty">Чатов пока нет</div>`;

    const discovered=(st.discovered||[]).filter(x=>!x.contact);
    const nearby=q('#lanNearby');
    if(nearby) nearby.innerHTML=discovered.length?discovered.map(d=>`<div class="lan-nearby"><span class="lan-avatar">${e(initials(d.display_name,d.lan_id))}</span><span><b>${e(d.display_name)}</b><small>${e(d.lan_id)}</small></span><div class="lan-nearby-actions"><button class="btn tiny" onclick="NoxisLanUI.add(${JSON.stringify(d.lan_id)})">Добавить</button><button class="lan-icon-btn small" onclick="NoxisLanUI.askBlock(${JSON.stringify(d.lan_id)},${JSON.stringify(d.display_name)})" title="Заблокировать">⊘</button></div></div>`).join(''):`<div class="lan-mini-empty">Нажмите «Найти»</div>`;
  }

  function peerContact() {
    return (lan.status?.contacts||[]).find(x=>x.lan_id===lan.peer)||null;
  }

  function renderChatShell() {
    if(!lan.peer){emptyChat();return;}
    const peer=peerContact();
    const name=peer?.display_name||lan.peerName||lan.peer;
    lan.peerName=name;
    const header=q('#lanChatHeader');
    if(header) header.innerHTML=`<div class="lan-chat-title"><div class="lan-avatar big">${e(initials(name,lan.peer))}</div><div><b>${e(name)}</b><span>${peer?.contact?e(lan.peer):`Не в контактах · ${e(lan.peer)}`}</span></div></div><div class="lan-chat-actions"><span class="lan-presence ${peer?.online?'on':''}">${peer?.online?'В сети':'Не в сети'}</span>${peer&&!peer.contact?`<button class="btn tiny secondary" onclick="NoxisLanUI.add(${JSON.stringify(lan.peer)})">Добавить</button>`:''}${peer?.contact?`<button class="lan-icon-btn" title="Удалить из контактов" onclick="NoxisLanUI.removePeer()">×</button>`:''}<button class="lan-icon-btn" title="Заблокировать" onclick="NoxisLanUI.askBlock(${JSON.stringify(lan.peer)},${JSON.stringify(name)})">⊘</button></div>`;
    const composer=q('#lanComposer');
    if(composer) composer.innerHTML=`<div class="lan-ai-actions"><button class="btn tiny secondary" onclick="NoxisLanUI.ai('reply')">✦ Предложить ответ</button><button class="btn tiny secondary" onclick="NoxisLanUI.ai('summary')">✦ Краткий итог</button></div><div class="lan-compose-row"><label class="lan-attach" title="Отправить файл">＋<input type="file" hidden onchange="NoxisLanUI.sendFile(this.files[0]);this.value=''" /></label><textarea id="lanText" class="lan-textarea" rows="1" placeholder="Сообщение…" oninput="this.style.height='auto';this.style.height=Math.min(this.scrollHeight,140)+'px'" onkeydown="if(event.key==='Enter'&&!event.shiftKey){event.preventDefault();NoxisLanUI.send()}" ></textarea><button id="lanSend" class="btn lan-send" onclick="NoxisLanUI.send()">Отправить</button></div><div id="lanSendProgress" class="lan-send-progress"><i></i></div>`;
  }

  function renderMessages(append=false) {
    const root=q('#lanMessages'); if(!root)return;
    if(!lan.messages.length){root.innerHTML=`<div class="lan-chat-empty compact"><div class="lan-empty-orb">◇</div><b>Начните диалог</b><span>Можно отправлять текст и файлы.</span></div>`;return;}
    const nearBottom=root.scrollHeight-root.scrollTop-root.clientHeight<130;
    root.innerHTML=lan.messages.map(m=>{
      const own=m.direction==='out';
      const file=m.file_name?`<a class="lan-file-card" ${m.file_token?`href="/api/noxis/file/download?token=${encodeURIComponent(m.file_token)}&name=${encodeURIComponent(m.file_name)}"`:''}><span>▧</span><div><b>${e(m.file_name)}</b><small>${fmt(m.file_size||0)}</small></div><i>⇣</i></a>`:'';
      const text=m.text?`<div class="lan-bubble-text">${e(m.text).replace(/\n/g,'<br>')}</div>`:'';
      const tm=new Date(Number(m.created_at||0)*1000).toLocaleTimeString([], {hour:'2-digit',minute:'2-digit'});
      return `<article class="lan-msg ${own?'own':'peer'}"><div class="lan-bubble">${text}${file}<div class="lan-msg-meta"><span>${e(tm)}</span>${own?`<i class="${m.status==='failed'?'bad':''}">${m.status==='failed'?'!':'✓'}</i>`:''}</div></div></article>`;
    }).join('');
    if(nearBottom||!append) requestAnimationFrame(()=>{root.scrollTop=root.scrollHeight;});
  }

  async function refresh(force=false) {
    try{
      const st=await api('/api/noxis/lan/status'); lan.status=st; renderStatus(); renderChatShell();
      if(lan.peer && !(st.contacts||[]).some(x=>x.lan_id===lan.peer&&!x.blocked)){lan.peer='';lan.messages=[];lan.cursor=0;emptyChat();}
      if(force&&lan.peer) await loadHistory(true);
    }catch(err){if(force)toast(err.message,true);}
  }

  async function discover(){try{await post('/api/noxis/lan/discover',{});setTimeout(()=>refresh(true),550);}catch(err){toast(err.message,true);}}
  async function add(id){try{const r=await post('/api/noxis/lan/contact/request',{lan_id:id});toast(r.already_contact?'Уже в контактах':'Запрос отправлен');await refresh(true);}catch(err){toast(err.message,true);}}
  async function respond(id,accept){try{await post('/api/noxis/lan/contact/respond',{request_id:id,accept:!!accept});toast(accept?'Контакт добавлен':'Запрос отклонён');await refresh(true);}catch(err){toast(err.message,true);}}

  async function setPolicy(policy){
    try{await post('/api/noxis/lan/privacy',{message_policy:policy});await refresh(false);toast('Настройки сохранены');}
    catch(err){toast(err.message,true);}
  }
  async function toggleRequests(){
    const current=lan.status?.privacy?.allow_contact_requests!==false;
    try{await post('/api/noxis/lan/privacy',{allow_contact_requests:!current});await refresh(false);toast('Настройки сохранены');}
    catch(err){toast(err.message,true);}
  }

  async function openPeer(id,name){lan.peer=String(id||'');lan.peerName=String(name||'');lan.cursor=0;lan.messages=[];renderStatus();renderChatShell();await loadHistory(true);restartChatTimer();}

  async function loadHistory(reset=false){
    if(!lan.peer||lan.busy)return; lan.busy=true;
    try{
      const after=reset?0:lan.cursor;
      const r=await api(`/api/noxis/lan/history?peer=${encodeURIComponent(lan.peer)}&after=${after}&limit=500`);
      const rows=Array.isArray(r.messages)?r.messages:[];
      if(reset)lan.messages=rows;else if(rows.length){const seen=new Set(lan.messages.map(x=>x.message_id));lan.messages.push(...rows.filter(x=>!seen.has(x.message_id)));}
      if(lan.messages.length)lan.cursor=Math.max(...lan.messages.map(x=>Number(x.seq||0)));
      renderMessages(!reset);
    }catch(err){if(reset)toast(err.message,true);}finally{lan.busy=false;}
  }

  async function send(){
    if(!lan.peer)return; const box=q('#lanText');const text=String(box?.value||'').trim();if(!text)return;
    const btn=q('#lanSend');if(btn)btn.disabled=true;
    try{await post('/api/noxis/lan/send',{peer:lan.peer,text});if(box){box.value='';box.style.height='auto';}await loadHistory(false);}catch(err){toast(err.message,true);}finally{if(btn)btn.disabled=false;}
  }

  async function sendFile(file){
    if(!file||!lan.peer)return; const bar=q('#lanSendProgress i');
    try{
      if(bar)bar.style.width='0%';
      const up=await uploadFile(file,'lan',p=>{if(bar)bar.style.width=Math.max(0,Math.min(48,p*.48))+'%';});
      if(bar)bar.style.width='52%';
      await post('/api/noxis/lan/send-file',{peer:lan.peer,token:up.token,text:''});
      if(bar)bar.style.width='100%';
      await loadHistory(false);toast('Файл отправлен');setTimeout(()=>{if(bar)bar.style.width='0%';},700);
    }catch(err){if(bar)bar.style.width='0%';toast(err.message,true);}
  }

  async function ai(action){
    if(!lan.peer)return;const out=q('#lanAiResult');if(out){out.hidden=false;out.classList.add('loading');out.innerHTML='<span class="nx-loader"></span> Думаю…';}
    try{
      const r=await post('/api/noxis/lan/ai',{peer:lan.peer,action,server:String(localStorage.noxisAiServer||'')});
      if(action==='reply'){
        const box=q('#lanText');if(box){box.value=String(r.text||'');box.dispatchEvent(new Event('input'));box.focus();}
        if(out)out.hidden=true;
      }else if(out){out.hidden=false;out.innerHTML=`<div><b>✦ Краткий итог</b><button onclick="this.parentElement.parentElement.hidden=true">×</button></div><p>${e(r.text||'').replace(/\n/g,'<br>')}</p>`;}
    }catch(err){if(out){out.hidden=false;out.innerHTML=`<span class="bad">${e(err.message)}</span>`;}}finally{if(out)out.classList.remove('loading');}
  }

  async function copyId(){
    const value=String(lan.status?.identity?.lan_id||'').trim();if(!value)return;
    try{await navigator.clipboard.writeText(value);toast('LAN ID скопирован');}
    catch{const ta=document.createElement('textarea');ta.value=value;ta.style.position='fixed';ta.style.opacity='0';document.body.appendChild(ta);ta.select();document.execCommand('copy');ta.remove();toast('LAN ID скопирован');}
  }

  function modalRoot(){return q('#modalRoot');}

  function removePeer(){
    if(!lan.peer)return;
    const root=modalRoot();if(!root)return;
    root.innerHTML=`<div class="modal open" onclick="if(event.target===this)closeModal()"><div class="modal-card glass-enter"><div class="modal-orbit">×</div><div class="eyebrow">LAN CHAT</div><h2>Удалить из контактов?</h2><p class="muted">История останется на этом устройстве, но ${e(lan.peerName||lan.peer)} больше не будет доверенным контактом.</p><div class="row mt"><button class="btn secondary" onclick="closeModal()">Отмена</button><button class="btn danger" onclick="NoxisLanUI.confirmRemovePeer()">Удалить</button></div></div></div>`;
  }

  async function confirmRemovePeer(){
    if(!lan.peer)return;
    try{await post('/api/noxis/lan/contact/delete',{peer:lan.peer});closeModal();await refresh(true);toast('Удалено из контактов');}catch(err){toast(err.message,true);}
  }

  function askBlock(id,name=''){
    const peer=String(id||lan.peer||'');if(!peer)return;
    const label=String(name||((lan.status?.contacts||[]).find(x=>x.lan_id===peer)?.display_name)||peer);
    const root=modalRoot();if(!root)return;
    root.innerHTML=`<div class="modal open" onclick="if(event.target===this)closeModal()"><div class="modal-card glass-enter"><div class="modal-orbit">⊘</div><div class="eyebrow">LAN CHAT</div><h2>Заблокировать?</h2><p class="muted">${e(label)} больше не сможет отправлять вам сообщения или запросы в контакты.</p><div class="row mt"><button class="btn secondary" onclick="closeModal()">Отмена</button><button class="btn danger" onclick="NoxisLanUI.block(${JSON.stringify(peer)})">Заблокировать</button></div></div></div>`;
  }

  async function block(id){
    const peer=String(id||'');if(!peer)return;
    try{await post('/api/noxis/lan/block',{peer});closeModal();if(lan.peer===peer){lan.peer='';lan.messages=[];lan.cursor=0;}await refresh(true);toast('Устройство заблокировано');}
    catch(err){toast(err.message,true);}
  }

  async function unblock(id){
    try{await post('/api/noxis/lan/unblock',{peer:String(id||'')});await refresh(false);toast('Устройство разблокировано');}
    catch(err){toast(err.message,true);}
  }

  function editName(){
    const current=lan.status?.identity?.display_name||'NØXIS Device';
    const root=modalRoot();if(!root)return;
    root.innerHTML=`<div class="modal open" onclick="if(event.target===this)closeModal()"><div class="modal-card glass-enter"><div class="modal-orbit">Ø</div><div class="eyebrow">LAN CHAT</div><h2>Имя устройства</h2><p class="muted">Это имя увидят ваши LAN-контакты.</p><label class="field mt"><span>Имя</span><input id="lanNameModal" class="input" maxlength="80" value="${e(current)}" autocomplete="off"></label><div class="row mt"><button class="btn secondary" onclick="closeModal()">Отмена</button><button class="btn" onclick="NoxisLanUI.saveName()">Сохранить</button></div></div></div>`;
    const input=q('#lanNameModal');if(input){input.addEventListener('keydown',ev=>{if(ev.key==='Enter'){ev.preventDefault();saveName();}});setTimeout(()=>{input.focus();input.select();},50);}
  }

  async function saveName(){
    const value=String(q('#lanNameModal')?.value||'').trim();if(!value){toast('Введите имя устройства',true);return;}
    try{await post('/api/noxis/lan/name',{display_name:value});closeModal();await refresh(true);toast('Имя сохранено');}catch(err){toast(err.message,true);}
  }

  function restartChatTimer(){if(lan.chatTimer)clearInterval(lan.chatTimer);lan.chatTimer=lan.peer?setInterval(()=>loadHistory(false),2800):null;}
  function stop(){if(lan.statusTimer)clearInterval(lan.statusTimer);if(lan.chatTimer)clearInterval(lan.chatTimer);lan.statusTimer=null;lan.chatTimer=null;}
  async function enter(){stop();emptyChat();await refresh(true);if(lan.peer)await loadHistory(true);lan.statusTimer=setInterval(()=>refresh(false),5000);restartChatTimer();}
  function leave(){stop();}

  window.NoxisLanUI={view,enter,leave,refresh,discover,add,respond,setPolicy,toggleRequests,openPeer,send,sendFile,ai,copyId,removePeer,confirmRemovePeer,askBlock,block,unblock,editName,saveName};
})();
