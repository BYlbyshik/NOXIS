(()=>{const field=document.querySelector('input[name=return_to]');if(field&&location.pathname==='/'&&/^#integration\?ticket=[0-9a-f]{32}(?:&send=1)?$/.test(location.hash))field.value='/'+location.hash;})();
(()=>{
  const $=(q,r=document)=>r.querySelector(q), $$=(q,r=document)=>[...r.querySelectorAll(q)];
  let initial={};
  try{initial=JSON.parse($('#setupInitial')?.value||'{}')||{};}catch{initial={};}
  const reinit=!!initial.reinitialize;
  $("#quickBackground").checked=initial.quick_background!==false;
  let step=0; const steps=$$('.setup-step'), dots=$$('.setup-progress i');
  const isAndroid=/Android/i.test(navigator.userAgent); const isMobile=isAndroid||innerWidth<760;
  $('#deviceClass').value=isMobile?'mobile':'desktop';
  if(isAndroid){$('#androidBgOption').hidden=false; $('#androidBackgroundPrompt').value='0'; $('#androidBgCheck').checked=false; $('#androidBiometricOption').hidden=false;}
  const cores=Math.max(1,Number(navigator.hardwareConcurrency||4));
  $('#setupWorkers').value=String(Math.min(16,Math.max(2,cores-1)));
  $('#setupConcurrency').value=String(Math.min(8,Math.max(3,Math.ceil(cores/2))));

  function fx(){const box=$('#spaceFx'); if(!box)return; const count=isMobile?12:24; for(let i=0;i<count;i++){const s=document.createElement('i');s.className='setup-star';s.style.cssText=`--x:${Math.random()*100}%;--y:${Math.random()*100}%;--s:${.5+Math.random()*2.2}px;--d:${12+Math.random()*26}s;--o:${.2+Math.random()*.8}`;box.appendChild(s)} for(let i=0;i<(isMobile?3:7);i++){const s=document.createElement('i');s.className='shooting-star';s.style.cssText=`--x:${20+Math.random()*90}%;--y:${-30+Math.random()*35}%;--delay:${-Math.random()*22}s;--dur:${14+Math.random()*18}s;--len:${90+Math.random()*160}px;--alpha:${.18+Math.random()*.28}`;box.appendChild(s)}} fx();

  function selectKeyMode(mode){
    $$('.setup-choice').forEach(x=>x.classList.toggle('selected',x.dataset.keymode===mode));
    $('#keyMode').value=mode;
    $('#customKeyWrap').hidden=mode!=='custom';
  }
  if(reinit){
    const brand=$('.setup-brand small'); if(brand)brand.textContent='REINITIALIZATION';
    const welcome=$('.setup-step[data-step="0"] h1'); if(welcome)welcome.textContent='Переинициализация NØXIS';
    const p=$('.setup-step[data-step="0"] p'); if(p)p.textContent='Повторно пройдите первоначальную настройку. Пустые секретные поля сохранят существующие значения.';
    const pinHint=$('#setupPinHint'); if(pinHint)pinHint.textContent='Оставьте оба поля пустыми, чтобы сохранить текущий PIN. Введите новый PIN в оба поля только если хотите его заменить.';
    $('#setupPin').placeholder='Пусто = оставить текущий'; $('#setupPin2').placeholder='Пусто = оставить текущий';
    if(initial.api_id)$('#setupApiId').value=String(initial.api_id);
    if(initial.has_api_hash)$('#setupApiHash').placeholder='Пусто = оставить текущий API hash';
    if(initial.bridge_bot)$('#setupBridgeBot').value=String(initial.bridge_bot);
    const storage=$('[name="storage_root"]'); if(storage)storage.value=String(initial.storage_root||'');
    if(initial.concurrency)$('#setupConcurrency').value=String(initial.concurrency);
    if(initial.crypto_workers)$('#setupWorkers').value=String(initial.crypto_workers);
    if(initial.traffic_profile){const radio=$(`input[name="traffic_profile"][value="${CSS.escape(String(initial.traffic_profile))}"]`);if(radio)radio.checked=true;}
    if(isAndroid&&typeof initial.android_background_prompt==='boolean'){$('#androidBgCheck').checked=!!initial.android_background_prompt;$('#androidBackgroundPrompt').value=initial.android_background_prompt?'1':'0';} if(isAndroid&&initial.biometric_enabled){$('#androidBiometricCheck').checked=true;$('#biometricEnabled').value='1';}
    if(initial.has_key){
      const grid=$('.setup-choice-grid');
      const keep=document.createElement('button'); keep.type='button'; keep.className='setup-choice selected'; keep.dataset.keymode='keep';
      keep.innerHTML='<span>◈</span><b>Сохранить текущий</b><small>Не менять существующий ключ шифрования.</small>';
      grid?.prepend(keep); selectKeyMode('keep');
    }
  }

  function show(n){step=n;steps.forEach((el,i)=>el.classList.toggle('active',i===n));dots.forEach((d,i)=>d.classList.toggle('active',i<=n));$('#setupBack').hidden=n===0;$('#setupNext').hidden=n===steps.length-1;$('#setupFinish').hidden=n!==steps.length-1;if(n===steps.length-1)summary();}
  function bad(el,msg){el.focus();el.classList.add('invalid');setTimeout(()=>el.classList.remove('invalid'),1200);alert(msg);return false}
  function validate(){
    if(step===1){const a=$('#setupPin'),b=$('#setupPin2');if(reinit&&!a.value&&!b.value){}else{if(a.value.length<4)return bad(a,'PIN должен содержать минимум 4 символа.');if(a.value!==b.value)return bad(b,'PIN не совпадает.')}}
    if(step===2){const id=$('#setupApiId').value.trim(),h=$('#setupApiHash').value.trim(),keepHash=reinit&&initial.has_api_hash&&String(initial.api_id||'')===id&&!h;if((id&&!h&&!keepHash)||(!id&&h))return bad(id?$('#setupApiHash'):$('#setupApiId'),'Заполните API ID и API hash вместе либо оставьте оба поля пустыми.');if(id&&!/^\d+$/.test(id))return bad($('#setupApiId'),'API ID должен быть числом.');if(h&&!/^[0-9a-fA-F]{32}$/.test(h))return bad($('#setupApiHash'),'API hash должен содержать 32 hex-символа.');const bot=$('#setupBridgeBot').value.trim();if(!/^@?[A-Za-z0-9_]{5,64}$/.test(bot))return bad($('#setupBridgeBot'),'Укажите username бота NØXIS.')}
    if(step===3&&$('#keyMode').value==='custom'){const k=$('#customKey');if(!/^[0-9a-fA-F]{64}$/.test(k.value.trim()))return bad(k,'Ключ должен содержать ровно 64 hex-символа.')}
    return true
  }
  function summary(){const profile=$('input[name=traffic_profile]:checked')?.value||'balanced'; const id=$('#setupApiId').value.trim();const h=$('#setupApiHash').value.trim();const tg=id?(h||initial.has_api_hash?'НАСТРОЕН':'ТРЕБУЕТ HASH'):'ПРОПУЩЕН'; const bot=$('#setupBridgeBot').value.trim()||'—';const mode=$('#keyMode').value;const keyLabel=mode==='keep'?'БЕЗ ИЗМЕНЕНИЙ':mode==='auto'?'БУДЕТ СОЗДАН':'ВАШ КЛЮЧ'; $('#setupSummary').innerHTML=`<div><span>Локальный доступ</span><b>${reinit&&!$('#setupPin').value?'БЕЗ ИЗМЕНЕНИЙ':'ЗАЩИЩЁН'}</b></div><div><span>Биометрия</span><b>${isAndroid&&$('#androidBiometricCheck')?.checked?'ВКЛЮЧЕНА':'PIN / ПАРОЛЬ'}</b></div><div><span>Telegram API</span><b>${tg}</b></div><div><span>Бот NØXIS</span><b>${bot.replace(/[<>&]/g,'')}</b></div><div><span>Ключ шифрования</span><b>${keyLabel}</b></div><div><span>Профиль</span><b>${profile.toUpperCase()}</b></div><div><span>Устройство</span><b>${isMobile?'MOBILE':'DESKTOP'}</b></div>`}
  // Initial setup can import an existing installation without provisioning a new identity.
  // The backend stages verified data; the next *cold start* applies it before opening any DB.
  const transferBtn=$('#setupTransferImport');
  transferBtn?.addEventListener('click',async()=>{
    const file=$('#setupTransferFile')?.files?.[0],pin=String($('#setupTransferPin')?.value||'').trim();
    const status=$('#setupTransferStatus');
    if(!file){if(status)status.textContent='Выберите архив NØXIS (.noxispack).';return;}
    if(!/^[A-Za-z0-9]{6}$/.test(pin)){if(status)status.textContent='PIN переноса: ровно шесть латинских букв или цифр.';return;}
    if(!confirm('Импорт заменит существующие данные NØXIS после полного перезапуска. Продолжить?'))return;
    transferBtn.disabled=true;
    if(status)status.textContent='Проверка целостности, расшифрование и подготовка базы…';
    try{
      const csrf=String($('#setupForm [name="csrf"]')?.value||'');
      const response=await fetch('/api/noxis/transfer/import',{
        method:'POST',credentials:'same-origin',cache:'no-store',
        headers:{'Content-Type':'application/octet-stream','X-Noxis-CSRF':csrf,'X-Noxis-Transfer-Pin':pin},
        body:file
      });
      let result={};try{result=await response.json();}catch{}
      if(!response.ok||result.ok===false)throw new Error(result.error||`HTTP ${response.status}`);
      if(status)status.textContent=`Архив проверен (${result.files} файлов). Теперь ПОЛНОСТЬЮ завершите NØXIS, включая его фоновый сервис Android, и запустите снова. Для входа потребуется PIN прежней установки.`;
      $('#setupNext').disabled=true;
      $('#setupFinish').disabled=true;
      transferBtn.textContent='Импорт подготовлен';
    }catch(error){if(status)status.textContent=`Не удалось импортировать: ${error?.message||String(error)}`;transferBtn.disabled=false;}
    finally{$('#setupTransferPin').value='';}
  });
  $('#setupTransferFile')?.addEventListener('change',()=>{const file=$('#setupTransferFile')?.files?.[0];const status=$('#setupTransferStatus');if(file&&status)status.textContent='Выбран архив: '+file.name;});
  $('#setupNext').onclick=()=>{if(validate())show(Math.min(steps.length-1,step+1))};$('#setupBack').onclick=()=>show(Math.max(0,step-1));
  $('.setup-choice-grid')?.addEventListener('click',e=>{const btn=e.target.closest('.setup-choice');if(!btn)return;selectKeyMode(btn.dataset.keymode||'auto');});
  $$('.profile-grid input').forEach(r=>r.onchange=()=>{const map={safe:[2,2],balanced:[5,Math.min(8,cores)],fast:[8,Math.min(12,cores)],max:[12,Math.min(16,cores)]};const v=map[r.value]||map.balanced;$('#setupConcurrency').value=v[0];$('#setupWorkers').value=v[1]});
  $('#androidBgCheck').onchange=e=>$('#androidBackgroundPrompt').value=e.target.checked?'1':'0'; $('#androidBiometricCheck')?.addEventListener('change',e=>$('#biometricEnabled').value=e.target.checked?'1':'0');
  $('#setupForm').addEventListener('submit',e=>{if(!validate()){e.preventDefault();return}$('#setupFinish').disabled=true;$('#setupFinish').innerHTML='Сохраняю…'});
  const serverError=($('.setup-error')?.textContent||'').trim();
  show(serverError?steps.length-1:0);
})();
