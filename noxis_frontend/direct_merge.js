'use strict';
/** NØXIS Direct Merge. Live statistics only: animation follows actual job state. */
window.NoxisDirectMergeUI = (() => {
  let currentMode = 'wifi';
  let active = false;
  let pollTimer = null;
  let pollBusy = false;
  let bioChallenge = '';
  let bioConfirmed = false;
  let senderId = '';
  let received = null;
  let lastStage = '';
  let log = [];
  let speeds = new Array(28).fill(0);
  let lastPoll = 0;
  const android = () => /Android/i.test(navigator.userAgent);
  const $m = id => document.getElementById(id);
  const fmt = n => {let num = Math.max(0, Number(n)||0);const u=['Б','КиБ','МиБ','ГиБ','ТиБ'];let k=0;while(num>=1024&&k<u.length-1){num/=1024;k++;}return `${k?num.toFixed(1):Math.round(num)} ${u[k]}`;};
  const timeFmt = n => {const sec=Math.max(0,Math.floor(Number(n)||0));return `${String(Math.floor(sec/3600)).padStart(2,'0')}:${String(Math.floor(sec%3600/60)).padStart(2,'0')}:${String(sec%60).padStart(2,'0')}`;};
  const esc = s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const stages = {idle:'Ожидание запуска',waiting:'Ожидание телефона',connecting:'Подключение к ПК',inventory:'Подготовка каталога',snapshot:'Снимок базы SQLite',hashing:'Вычисление SHA-256',sending:'Передача данных',receiving:'Приём данных',validating:'Проверка целостности',ready_restart:'Данные приняты. Требуется перезапуск ПК',done:'Передача завершена',error:'Операция завершилась с ошибкой',cancelled:'Перенос остановлен'};
  function event(text,type='info') {const msg=String(text||'').trim();if(!msg)return;log.push({time:new Date().toLocaleTimeString('ru-RU'),msg,type});log=log.slice(-80);drawLog();}
  function drawLog(){const el=$m('nxmLog');if(!el)return;el.innerHTML=log.length?log.map(x=>`<div class="nxm-log-entry nxm-log-${x.type}"><time>${esc(x.time)}</time><span>${esc(x.msg)}</span></div>`).join(''):'<p>События появятся после запуска.</p>';el.scrollTop=el.scrollHeight;}
  function mode(value){currentMode=value==='usb'?'usb':'wifi';document.querySelectorAll('[data-nxm-mode]').forEach(b=>{const is=b.dataset.nxmMode===currentMode;b.classList.toggle('selected',is);b.setAttribute('aria-pressed',is?'true':'false');});const hint=$m('nxmModeHint');if(hint)hint.textContent=currentMode==='wifi'?'Оба устройства должны быть в одной локальной сети. На ПК разрешите порт в брандмауэре.':'USB: включите отладку по USB. ПК создаст туннель adb reverse; телефон подключится к 127.0.0.1.';const host=$m('nxmHost');if(host){host.readOnly=currentMode==='usb';if(currentMode==='usb')host.value='127.0.0.1';else if(host.value==='127.0.0.1')host.value='';}}
  function view(){const mobile=android();return `
    <section class="nxm-shell" aria-label="NØXIS Direct Merge">
      <div class="nxm-heading"><div><span class="nxm-overline"><span class="nxm-overline-dot"></span> NOXIS / SECURE TRANSFER</span><h1>Прямой перенос</h1><p>Одностороннее объединение: <strong>Android → компьютер</strong>. Без TAR, без замены существующей базы. Сверка SHA‑256 для каждого файла.</p></div><span class="nxm-version">DIRECT MERGE <b>01</b></span></div>
      <div class="nxm-stage-card" id="nxmStageCard">
        <div class="nxm-stage-top"><span class="nxm-live" id="nxmLive"><i></i> <span id="nxmLiveText">НЕТ АКТИВНОГО ПЕРЕНОСА</span></span><span class="nxm-connection" id="nxmConn">${currentMode==='usb'?'USB · ADB':'WI‑FI · LAN'}</span></div>
        <div class="nxm-flow" id="nxmFlow" aria-label="Поток данных от телефона к компьютеру">
          <div class="nxm-endpoint nxm-source"><div class="nxm-device-icon">▯</div><b>ANDROID</b><small>ИСТОЧНИК</small></div>
          <div class="nxm-stream"><div class="nxm-stream-line"></div><div class="nxm-stream-particles">${[...Array(9)].map((_,i)=>`<span style="--delay:${(i*0.19).toFixed(2)}s;--offset:${(i%3-1)*13}px;--size:${i%3===0?5:3}px"></span>`).join('')}</div><div class="nxm-stream-center">⇢</div></div>
          <div class="nxm-endpoint nxm-destination"><div class="nxm-device-icon">▣</div><b>WINDOWS</b><small>ОБЪЕДИНЕНИЕ</small></div>
        </div>
        <div class="nxm-statline"><div><span id="nxmStageName">Ожидание запуска</span><small id="nxmFileName">Без активного подключения</small></div><strong id="nxmPercent">0%</strong></div>
        <div class="nxm-progress" role="progressbar" aria-label="Прогресс переноса" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0" id="nxmProgress"><div class="nxm-progress-fill" id="nxmFill"><div class="nxm-progress-glow"></div></div><div class="nxm-progress-markers"><i></i><i></i><i></i><i></i></div></div>
        <div class="nxm-metrics"><div><span>ПЕРЕНЕСЕНО</span><b id="nxmBytes">0 Б / —</b></div><div><span>СКОРОСТЬ</span><b id="nxmSpeed">0 Б/с</b></div><div><span>ФАЙЛЫ</span><b id="nxmFiles">0 / —</b></div><div><span>ВРЕМЯ / ETA</span><b id="nxmETA">00:00:00 / —</b></div></div>
        <div class="nxm-traffic"><div class="nxm-traffic-heading"><span>ПОТОК ДАННЫХ / LIVE THROUGHPUT</span><small id="nxmTrafficLabel">ожидание</small></div><div class="nxm-signal" id="nxmSignal">${[...Array(28)].map(()=>'<i></i>').join('')}</div></div>
        <div class="nxm-alert" id="nxmAlert" hidden></div>
        <div class="nxm-merge-last" id="nxmLastMerge" hidden></div>
      </div>
      <div class="nxm-control-card"><div class="nxm-card-head"><div><span class="nxm-overline">${mobile?'ЭТАП 2 · ИСТОЧНИК':'ЭТАП 1 · ПРИЁМНИК'}</span><h2>${mobile?'Отправить данные':'Подготовить приём'}</h2></div><span class="nxm-direction">${mobile?'Только отправка':'Только приём'}</span></div>
        <div class="nxm-mode" role="group" aria-label="Способ соединения"><button type="button" data-nxm-mode="wifi" class="selected" onclick="NoxisDirectMergeUI.mode('wifi')">◉ Wi‑Fi</button><button type="button" data-nxm-mode="usb" onclick="NoxisDirectMergeUI.mode('usb')">⌁ USB</button></div><p id="nxmModeHint" class="nxm-hint">Оба устройства должны быть в одной локальной сети. На ПК разрешите порт в брандмауэре.</p>
        ${mobile?`<div class="nxm-fields"><label>Адрес ПК<input id="nxmHost" class="input" inputmode="decimal" placeholder="192.168.1.15" autocomplete="off"></label><label>Порт<input id="nxmPort" class="input" type="number" value="39473" min="1024" max="65535"></label><label class="nxm-field-wide">Ключ сопряжения с ПК<input id="nxmPair" class="input nxm-mono" placeholder="64 символа, скопируйте на компьютере" autocomplete="off" spellcheck="false"></label><label class="nxm-field-wide">Локальный пароль NOXIS на телефоне<input id="nxmPin" class="input" type="password" placeholder="Пароль для разового подтверждения" autocomplete="off"></label></div><div class="nxm-actions"><button class="btn nxm-main-btn" id="nxmStart" onclick="NoxisDirectMergeUI.startSender()">⇢ Начать передачу</button><button class="btn secondary" id="nxmBioBtn" onclick="NoxisDirectMergeUI.biometric()">◉ Биометрия</button><button class="btn secondary" onclick="NoxisDirectMergeUI.cancelSender()">Остановить</button></div><p class="nxm-hint" id="nxmBioStatus">Биометрия — альтернативное подтверждение вместо пароля. На ПК приём уже должен быть разрешён.</p>`:
          `<div class="nxm-fields"><label>Порт приёма<input id="nxmPort" class="input" type="number" value="39473" min="1024" max="65535"></label><label>Локальный пароль NOXIS на компьютере<input id="nxmPin" class="input" type="password" placeholder="Подтвердите доступ к данным" autocomplete="off"></label></div><div class="nxm-actions"><button class="btn nxm-main-btn" id="nxmStart" onclick="NoxisDirectMergeUI.startReceiver()">◉ Разрешить приём</button><button class="btn secondary" onclick="NoxisDirectMergeUI.stopReceiver()">Остановить</button></div><div class="nxm-pair-card" id="nxmPairCard" hidden><div><small>ДАННЫЕ ДЛЯ ТЕЛЕФОНА</small><b id="nxmAddress">—</b><span class="nxm-hint">Скопируйте ключ на телефон. Никому другому его не передавайте.</span></div><div class="nxm-pair-key" id="nxmPairKey">—</div><button class="btn secondary" onclick="NoxisDirectMergeUI.copyPair()">Копировать ключ</button></div>`}
      </div>
      <details class="nxm-details"><summary><span>⌁</span> Журнал передачи и предупреждения <i>▾</i></summary><div class="nxm-log" id="nxmLog"><p>События появятся после запуска.</p></div></details>
      <p class="nxm-footnote">На ПК объединение выполняется после перезапуска NOXIS, когда базы закрыты. Исходные данные телефона не удаляются. Файлы с конфликтами сохраняются отдельно; неразрешённые записи баз остаются в импортированном снимке.</p>
    </section>`;}
  function setText(id, value) {const el=$m(id);if(el)el.textContent=String(value??'');}
  function updateStatus(job) {
    if(!$m('nxmStageCard'))return;
    received = job || {};
    const stage=String(job.stage||'idle');const isBusy=['connecting','inventory','snapshot','hashing','sending','receiving','validating'].includes(stage);
    const flowing=['sending','receiving'].includes(stage) && Number(job.idle_seconds||0)<13 && (stage==='sending'||Number(job.bytes_done||0)>0);
    const checking=['hashing','validating','snapshot'].includes(stage);
    const card=$m('nxmStageCard'),stream=$m('nxmFlow');
    card.classList.toggle('nxm-active',isBusy);stream.classList.toggle('nxm-flowing',flowing);stream.classList.toggle('nxm-checking',checking);
    const warning=['sending','receiving'].includes(stage)&&Number(job.idle_seconds||0)>20;
    setText('nxmLiveText', stage==='ready_restart'?'ГОТОВО · ОЖИДАНИЕ ПЕРЕЗАПУСКА':stage==='done'?'ПЕРЕДАЧА ЗАВЕРШЕНА':stage==='error'?'ОШИБКА ПЕРЕНОСА':isBusy?'ЗАЩИЩЁННОЕ СОЕДИНЕНИЕ':'НЕТ АКТИВНОГО ПЕРЕНОСА');
    setText('nxmConn',`${String(job.mode||currentMode).toUpperCase()} · ${flowing?'ПЕРЕДАЧА':stage.toUpperCase()}`);
    setText('nxmStageName',stages[stage]||stage);
    const hashing=stage==='hashing'&&Number(job.hash_total)>0;
    const hashText=hashing?` · SHA‑256 ${fmt(job.hash_done)} / ${fmt(job.hash_total)}`:'';
    setText('nxmFileName',String(job.current_file||(stage==='idle'?'Без активного подключения':'Ожидание следующего файла'))+hashText);
    const pct=Math.max(0,Math.min(100,Number(job.percent||0)));
    setText('nxmPercent',`${pct.toFixed(pct===0||pct===100?0:1)}%`);
    const fill=$m('nxmFill');if(fill)fill.style.width=`${pct}%`;
    const progress=$m('nxmProgress');if(progress)progress.setAttribute('aria-valuenow',String(pct));
    setText('nxmBytes',`${fmt(job.bytes_done)} / ${Number(job.bytes_total)>0?fmt(job.bytes_total):'—'}`);
    setText('nxmSpeed',`${fmt(job.bytes_per_second)}/с`);
    setText('nxmFiles',`${Number(job.files_done||0).toLocaleString('ru-RU')} / ${Number(job.files_total)>0?Number(job.files_total).toLocaleString('ru-RU'):'—'}`);
    const remaining=Number(job.bytes_total||0)-Number(job.bytes_done||0);
    const eta=Number(job.bytes_per_second)>0&&remaining>0?timeFmt(remaining/Number(job.bytes_per_second)):'—';
    setText('nxmETA',`${timeFmt(job.elapsed)} / ${eta}`);
    if(stage!==lastStage){event(stages[stage]||stage,stage==='error'?'error':'info');lastStage=stage;}
    const message=job.error?String(job.error):warning?`Нет новых данных ${Math.floor(job.idle_seconds)} секунд. Проверьте соединение.`:stage==='ready_restart'?'Все файлы проверены. Перезапустите NOXIS на ПК для объединения с существующими данными.':'';
    const alert=$m('nxmAlert');if(alert){alert.hidden=!message;alert.textContent=message;alert.classList.toggle('nxm-error',stage==='error');}
    const t=performance.now();if(t-lastPoll>=700){lastPoll=t;speeds.push(flowing?Math.max(0,Number(job.bytes_per_second)||0):0);speeds.shift();const max=Math.max(...speeds,1000);const bars=$m('nxmSignal')?.children;for(let i=0;bars&&i<bars.length;i++)bars[i].style.height=`${Math.max(8,Math.round(speeds[i]/max*100))}%`;}
    setText('nxmTrafficLabel',flowing?'получение данных':checking?'проверка данных':stage==='ready_restart'?'готово':'соединение неактивно');
  }
  async function poll() {
    if(!active||pollBusy)return;
    pollBusy=true;
    try {
      const url='/api/noxis/direct-merge/status'+(android()&&senderId?'?id='+encodeURIComponent(senderId):'');
      const response=await api(url,{timeoutMs:4000});
      if(!response.ok)throw new Error(response.error||'Нет ответа');
      if(response.job)updateStatus(response.job);
      if(bioChallenge&&!bioConfirmed){
        const x=await api('/api/noxis/direct-merge/biometric/status?challenge='+encodeURIComponent(bioChallenge),{timeoutMs:3500});
        if(x.confirmed){bioConfirmed=true;setText('nxmBioStatus','✓ Биометрия подтверждена. Можно начать перенос без ввода PIN.');event('Телефон подтвердил операцию биометрией','ok');}
      }
    }catch(e){const el=$m('nxmAlert');if(el){el.hidden=false;el.textContent='Нет связи с локальным NOXIS: '+e.message;}}
    finally{pollBusy=false;}
  }
  async function startReceiver(){const start=$m('nxmStart');if(start)start.disabled=true;try{const response=await post('/api/noxis/direct-merge/start-receiver',{pin:$m('nxmPin')?.value||'',mode:currentMode,port:Number($m('nxmPort')?.value||39473)});$m('nxmPin').value='';const job=response.job;const el=$m('nxmPairCard');if(el)el.hidden=false;setText('nxmAddress',`${job.host}:${job.port}`);setText('nxmPairKey',job.pair_key);$m('nxmPairKey').dataset.pairKey=job.pair_key;event('ПК разрешил защищённый приём по '+job.mode.toUpperCase(),'ok');updateStatus(job);}catch(e){event(e.message,'error');alertError(e);}finally{if(start)start.disabled=false;}}
  async function stopReceiver(){try{const r=await post('/api/noxis/direct-merge/stop-receiver',{});event('Приём остановлен. Уже полученные данные не удалены.','info');updateStatus(r.job||{stage:'cancelled'});const el=$m('nxmPairCard');if(el)el.hidden=true;}catch(e){alertError(e);}}
  async function startSender(){const start=$m('nxmStart');if(start)start.disabled=true;try{const pin=$m('nxmPin')?.value||'';if(!pin&&!bioConfirmed)throw new Error('Введите локальный пароль или подтвердите биометрию.');const response=await post('/api/noxis/direct-merge/start-sender',{host:currentMode==='usb'?'127.0.0.1':($m('nxmHost')?.value||'').trim(),port:Number($m('nxmPort')?.value||39473),mode:currentMode,pair_key:($m('nxmPair')?.value||'').replace(/\s+/g,''),pin,bio_challenge:bioConfirmed?bioChallenge:''});$m('nxmPin').value='';bioChallenge='';bioConfirmed=false;senderId=response.job.id;event('Телефон начал передачу данных.','ok');updateStatus(response.job);}catch(e){event(e.message,'error');alertError(e);}finally{if(start)start.disabled=false;}}
  async function cancelSender(){try{if(!senderId)throw new Error('Активная передача не найдена.');await post('/api/noxis/direct-merge/cancel-sender',{id:senderId});event('Запрошена остановка на телефоне.','info');}catch(e){alertError(e);}}
  async function biometric(){try{if(!android())throw new Error('Биометрия доступна только на телефоне.');const r=await post('/api/noxis/direct-merge/biometric/challenge',{});bioChallenge=r.challenge;bioConfirmed=false;setText('nxmBioStatus','Подтвердите перенос в системном окне Android…');location.href='noxis://biometric-merge?challenge='+encodeURIComponent(bioChallenge);}catch(e){alertError(e);}}
  async function copyPair(){const key=$m('nxmPairKey')?.dataset.pairKey||'';if(!key)return;try{await navigator.clipboard.writeText(key);event('Ключ сопряжения скопирован в буфер обмена.','ok');}catch(e){event('Скопируйте ключ вручную из поля выше.','info');}}
  function alertError(err){const msg=String(err?.message||err||'Ошибка переноса');const el=$m('nxmAlert');if(el){el.hidden=false;el.classList.add('nxm-error');el.textContent=msg;}if(typeof toast==='function')toast(msg,true);}
  async function loadHistory(){
    if(android())return;
    try{
      const r=await api('/api/noxis/direct-merge/history',{timeoutMs:4500});
      const last=(r.history||[])[0], box=$m('nxmLastMerge');
      if(!box||!last)return;
      box.hidden=false;
      if(last.stage==='merged'){
        const x=last.report||{};
        box.textContent=`✓ Последнее объединение: ${Number(x.files_added||0)} файлов обновлено/добавлено, ${Number(x.db_rows_inserted||0)} строк баз добавлено, ${Number(x.conflicts_copied||0)} конфликтов сохранено отдельно.`;
      }else{box.textContent=`Готовый перенос ожидает перезапуска NOXIS: ${Number(last.files_total||0)} файлов.`;}
    }catch{}
  }
  function enter(){active=true;mode(currentMode);drawLog();if(received)updateStatus(received);clearInterval(pollTimer);poll();loadHistory();pollTimer=setInterval(poll,1100);}
  function leave(){active=false;clearInterval(pollTimer);pollTimer=null;}
  return {view,enter,leave,mode,startReceiver,stopReceiver,startSender,cancelSender,biometric,copyPair};
})();
