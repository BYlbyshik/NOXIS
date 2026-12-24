'use strict';

function aiSafeJsonRead(storage,key,fallback){
  try{const raw=storage.getItem(key);if(!raw)return fallback;const value=JSON.parse(raw);return value??fallback;}catch{return fallback;}
}
function aiSafeSet(storage,key,value){try{storage.setItem(key,typeof value==='string'?value:JSON.stringify(value));}catch{}}
function aiSafeRemove(storage,key){try{storage.removeItem(key);}catch{}}

let aiChatAttachments=Array.isArray(aiSafeJsonRead(sessionStorage,'noxisAiPendingFiles',[]))?aiSafeJsonRead(sessionStorage,'noxisAiPendingFiles',[]):[];
let aiChatBusy=false;
let aiChatMessagesCache=[];
let aiChatHistoryCache=[];
let aiChatLiveJob=null;
let aiChatPollTimer=null;
let aiChatEventSource=null;
let aiChatReconnectFailures=0;
let aiChatLastGoodContact=0;
let aiChatStatusTimer=null;

function aiChatId(){
  const existing=String(localStorage.noxisAiChatId||'main').trim();
  return existing||'main';
}
function aiTargetKey(){return String(localStorage.noxisAiServer||'').trim();}
function aiTargetLabel(){return aiTargetKey()||'Это устройство';}
function aiDraft(){try{return String(sessionStorage.getItem('noxisAiDraft')||'');}catch{return '';}}
function aiRememberDraft(value){aiSafeSet(sessionStorage,'noxisAiDraft',String(value||''));}
window.aiRememberDraft=aiRememberDraft;
function aiSavePendingFiles(){aiSafeSet(sessionStorage,'noxisAiPendingFiles',aiChatAttachments);}
function aiActiveJobId(){return String(localStorage.noxisAiActiveJob||'').trim();}
function aiSetActiveJobId(value){const id=String(value||'').trim();if(id)localStorage.noxisAiActiveJob=id;else localStorage.removeItem('noxisAiActiveJob');}
function aiJobRunning(job){return ['queued','starting','streaming','cancelling'].includes(String(job?.status||''));}

function aiFormatMessage(text){
  const safe=esc(String(text||''));
  const parts=safe.split('```');
  return parts.map((part,i)=>i%2?`<pre class="ai-code"><code>${part}</code></pre>`:`<div class="ai-text">${part.replace(/\n/g,'<br>')}</div>`).join('');
}

function aiMessageAttachments(items){
  const list=Array.isArray(items)?items:[];
  if(!list.length)return '';
  return `<div class="ai-message-files">${list.map(f=>{
    const name=String(f?.name||f?.original_name||'file');
    const token=String(f?.token||'');
    return token?`<a href="/api/noxis/file/download?token=${encodeURIComponent(token)}&name=${encodeURIComponent(name)}" class="ai-message-file"><span>▧</span><b>${esc(name)}</b><small>${fmtBytes(f?.size||0)}</small></a>`:`<span class="ai-message-file"><span>▧</span><b>${esc(name)}</b></span>`;
  }).join('')}</div>`;
}

function aiRenderMessages(messages){
  aiChatMessagesCache=Array.isArray(messages)?messages:[];
  const root=$('#aiChatMessages');
  if(!root)return;
  if(!aiChatMessagesCache.length){
    root.innerHTML=empty('✦','Новый диалог','Напишите сообщение или приложите файлы. Текстовые документы попадут в контекст, изображения отправятся vision-модели.');
    return;
  }
  const nearBottom=root.scrollHeight-root.scrollTop-root.clientHeight<120;
  root.innerHTML=aiChatMessagesCache.map((m,i)=>{
    const role=String(m.role||'assistant');
    const user=role==='user';
    const meta=[];
    if(m.model)meta.push(String(m.model));
    if(m.server)meta.push(String(m.server));
    const streaming=!!m.streaming;
    const content=String(m.content||'');
    const body=content?aiFormatMessage(content):streaming?'<div class="ai-thinking-dots"><i></i><i></i><i></i></div>':'<div class="muted">Нет текста ответа</div>';
    return `<article class="ai-chat-message ${user?'user':'assistant'} ${streaming?'streaming':''}"><div class="ai-chat-avatar">${user?'YOU':'✦'}</div><div class="ai-chat-bubble"><div class="ai-chat-role">${user?'Вы':'NØXIS AI'}${meta.length?`<small>${esc(meta.join(' · '))}</small>`:''}</div>${body}${streaming?'<span class="ai-stream-caret"></span>':''}${aiMessageAttachments(m.attachments)}${!user&&!streaming?`<div class="ai-msg-actions"><button class="btn tiny secondary" onclick="aiCopyMessage(${i})">Копировать</button></div>`:''}</div></article>`;
  }).join('');
  if(nearBottom||aiChatLiveJob)requestAnimationFrame(()=>{root.scrollTop=root.scrollHeight;});
}

function aiRenderCombined(){
  const list=[...aiChatHistoryCache];
  const job=aiChatLiveJob;
  if(job&&String(job.status||'')!=='done'){
    list.push({role:'user',content:job.user_message||'Проанализируй приложенные файлы.',attachments:job.user_attachments||[],server:job.server||aiTargetLabel(),liveJob:true});
    const err=String(job.error||'');
    const content=String(job.content||'')||(String(job.status)==='error'?`Ошибка: ${err}`:String(job.status)==='cancelled'?'Генерация остановлена.':'');
    list.push({role:'assistant',content,attachments:[],model:job.model||'',server:job.server||aiTargetLabel(),streaming:aiJobRunning(job),liveJob:true});
  }
  aiRenderMessages(list);
  aiUpdateJobUi();
}

async function aiCopyMessage(index){
  const msg=aiChatMessagesCache[Number(index)];
  if(!msg)return;
  try{await navigator.clipboard.writeText(String(msg.content||''));toast('Ответ скопирован');}
  catch{toast('Не удалось скопировать',true);}
}
window.aiCopyMessage=aiCopyMessage;

function renderAiPendingAttachments(){
  const root=$('#aiPendingFiles');
  if(!root)return;
  root.innerHTML=aiChatAttachments.map((f,i)=>`<span class="ai-file-chip"><span>▧</span><b>${esc(f.original_name||f.name||'file')}</b><small>${esc(f.size_human||fmtBytes(f.size||0))}</small><button onclick="aiRemoveAttachment(${i})" aria-label="Убрать файл">×</button></span>`).join('');
}
function aiRemoveAttachment(index){aiChatAttachments.splice(Number(index),1);aiSavePendingFiles();renderAiPendingAttachments();}
window.aiRemoveAttachment=aiRemoveAttachment;

async function aiAttachFiles(files){
  const list=[...(files||[])];
  if(!list.length)return;
  const group=`chat_${Date.now()}_${Math.random().toString(36).slice(2,8)}`;
  const progress=$('#aiChatUploadProgress');
  let completed=0;
  const total=list.reduce((n,f)=>n+Number(f.size||0),0)||1;
  try{
    for(const file of list){
      const uploaded=await uploadFile(file,'ai_chat',p=>{
        if(progress)progress.style.width=Math.min(100,Math.round((completed+Number(file.size||0)*(p/100))*100/total))+'%';
      },{group});
      aiChatAttachments.push(uploaded);
      completed+=Number(file.size||0);
      aiSavePendingFiles();
      renderAiPendingAttachments();
    }
    if(progress)progress.style.width='100%';
    toast(`Добавлено файлов: ${list.length}`);
    setTimeout(()=>{if(progress)progress.style.width='0%';},700);
  }catch(e){toast(e.message,true);if(progress)progress.style.width='0%';}
}
window.aiAttachFiles=aiAttachFiles;

function aiJobStatusText(job){
  if(!job)return 'Готов к запросу';
  const status=String(job.status||'');
  const elapsed=job.started_at?Math.max(0,(Date.now()/1000)-Number(job.started_at||0)):0;
  const count=Number(job.chars||String(job.content||'').length||0);
  const phase=String(job.phase||status||'ИИ');
  const meta=[];
  if(aiJobRunning(job))meta.push(`${elapsed.toFixed(elapsed<10?1:0)} с`);
  if(count)meta.push(`${count} симв.`);
  if(job.model)meta.push(String(job.model));
  if(job.engine)meta.push(String(job.engine));
  return `${phase}${meta.length?' · '+meta.join(' · '):''}`;
}

function aiUpdateJobUi(){
  const job=aiChatLiveJob;
  aiChatBusy=aiJobRunning(job);
  const send=$('#aiChatSend');
  const stop=$('#aiChatStop');
  const status=$('#aiChatState');
  const indicator=$('#aiChatLiveIndicator');
  if(send){send.disabled=aiChatBusy;send.textContent=aiChatBusy?'Генерация…':'Отправить';}
  if(stop)stop.hidden=!aiChatBusy;
  if(indicator){indicator.classList.toggle('on',aiChatBusy);indicator.textContent=aiChatBusy?'LIVE':'IDLE';}
  if(status){
    if(job)status.textContent=aiJobStatusText(job);
    else status.textContent='Готово. Чат и черновик сохраняются при переходе между разделами.';
    status.classList.toggle('bad',String(job?.status||'')==='error');
  }
  clearInterval(aiChatStatusTimer);
  aiChatStatusTimer=null;
  if(aiChatBusy&&status){
    aiChatStatusTimer=setInterval(()=>{if($('#aiChatState')&&aiChatLiveJob)$('#aiChatState').textContent=aiJobStatusText(aiChatLiveJob);},1000);
  }
}

function aiStopPolling(){
  if(aiChatPollTimer){clearTimeout(aiChatPollTimer);aiChatPollTimer=null;}
  if(aiChatEventSource){try{aiChatEventSource.close();}catch{}aiChatEventSource=null;}
}

async function aiApplyJobSnapshot(r){
  aiChatLastGoodContact=Date.now();
  aiChatReconnectFailures=0;
  if(r?.missing||!r?.job){
    aiStopPolling();
    aiSetActiveJobId('');
    aiChatLiveJob=null;
    aiChatBusy=false;
    aiRenderCombined();
    return;
  }
  aiChatLiveJob=r.job;
  aiRenderCombined();
  const status=String(aiChatLiveJob.status||'');
  if(aiJobRunning(aiChatLiveJob))return;
  aiStopPolling();
  if(status==='done'){
    aiSetActiveJobId('');
    aiChatLiveJob=null;
    aiChatBusy=false;
    await loadAiChat(false);
    if(typeof refreshJobs==='function')refreshJobs();
    if(state?.route==='ai-models')toast('Ответ ИИ готов');
    return;
  }
  aiChatBusy=false;
  aiUpdateJobUi();
}

function aiReconnectMessage(){
  const status=$('#aiChatState');
  if(!status)return;
  const elapsed=aiChatLastGoodContact?Math.max(0,(Date.now()-aiChatLastGoodContact)/1000):0;
  status.textContent=elapsed>4?'Служба NØXIS временно недоступна — переподключаюсь к задаче ИИ…':'Переподключаюсь к задаче ИИ…';
  status.classList.remove('bad');
}

function aiStartJobFeed(delay=0){
  const id=aiActiveJobId();
  if(!id)return;
  if(typeof EventSource==='undefined'){
    aiChatPollTimer=setTimeout(aiPollJob,Math.max(250,delay||0));
    return;
  }
  if(aiChatPollTimer){clearTimeout(aiChatPollTimer);aiChatPollTimer=null;}
  if(aiChatEventSource){try{aiChatEventSource.close();}catch{}aiChatEventSource=null;}
  const open=()=>{
    const currentId=aiActiveJobId();
    if(!currentId||currentId!==id)return;
    let source;
    try{source=new EventSource('/api/noxis/ai/chat/job/stream?id='+encodeURIComponent(id));}
    catch{aiChatPollTimer=setTimeout(aiPollJob,800);return;}
    aiChatEventSource=source;
    source.onopen=()=>{if(source!==aiChatEventSource)return;aiChatReconnectFailures=0;aiChatLastGoodContact=Date.now();};
    source.onmessage=event=>{
      if(source!==aiChatEventSource)return;
      try{
        const payload=JSON.parse(String(event.data||'{}'));
        Promise.resolve(aiApplyJobSnapshot(payload)).catch(()=>{});
      }catch{}
    };
    source.onerror=()=>{
      if(source!==aiChatEventSource)return;
      try{source.close();}catch{}
      aiChatEventSource=null;
      if(!aiActiveJobId())return;
      aiChatReconnectFailures+=1;
      if(aiChatReconnectFailures>=2)aiReconnectMessage();
      aiChatPollTimer=setTimeout(aiPollJob,Math.min(2500,700+aiChatReconnectFailures*250));
    };
  };
  if(delay>0)aiChatPollTimer=setTimeout(()=>{aiChatPollTimer=null;open();},delay);
  else open();
}

async function aiPollJob(){
  if(aiChatPollTimer){clearTimeout(aiChatPollTimer);aiChatPollTimer=null;}
  const id=aiActiveJobId();
  if(!id)return;
  try{
    const r=await api('/api/noxis/ai/chat/job?id='+encodeURIComponent(id));
    await aiApplyJobSnapshot(r);
    if(aiActiveJobId()&&aiJobRunning(aiChatLiveJob))aiStartJobFeed(120);
  }catch(e){
    aiChatReconnectFailures+=1;
    if(aiChatReconnectFailures>=2)aiReconnectMessage();
    // Do not replace the live model phase with the browser's generic
    // "Failed to fetch". Android's sticky foreground service may be restarting
    // after memory pressure; keep the job visible and retry with backoff.
    aiChatPollTimer=setTimeout(aiPollJob,Math.min(3500,900+aiChatReconnectFailures*350));
  }
}

async function loadAiChat(resume=true){
  const root=$('#aiChatMessages');
  if(!root)return;
  try{
    let r=await api('/api/noxis/ai/chat/history?id='+encodeURIComponent(aiChatId()));
    aiChatHistoryCache=Array.isArray(r.messages)?r.messages:[];
    if(resume){
      const id=aiActiveJobId();
      if(id){
        const jr=await api('/api/noxis/ai/chat/job?id='+encodeURIComponent(id));
        if(jr.job){
          aiChatLiveJob=jr.job;
          if(String(jr.job.status||'')==='done'){
            aiSetActiveJobId('');aiChatLiveJob=null;
            r=await api('/api/noxis/ai/chat/history?id='+encodeURIComponent(aiChatId()));
            aiChatHistoryCache=Array.isArray(r.messages)?r.messages:[];
          }else if(aiJobRunning(jr.job)){
            aiStartJobFeed(80);
          }
        }else{aiSetActiveJobId('');aiChatLiveJob=null;}
      }
    }
    aiRenderCombined();
    renderAiPendingAttachments();
    const input=$('#aiChatInput');if(input&&input.value!==aiDraft())input.value=aiDraft();
    const target=$('#aiChatTarget');if(target)target.textContent=aiTargetLabel();
  }catch(e){root.innerHTML=empty('!','Чат недоступен',e.message);}
}
window.loadAiChat=loadAiChat;

async function clearAiChat(){
  if(!confirm('Очистить историю этого ИИ-чата?'))return;
  try{
    const active=aiActiveJobId();if(active&&aiJobRunning(aiChatLiveJob))await post('/api/noxis/ai/chat/cancel',{job_id:active});
    await post('/api/noxis/ai/chat/clear',{chat_id:aiChatId()});
    aiStopPolling();aiSetActiveJobId('');aiChatLiveJob=null;aiChatHistoryCache=[];aiChatAttachments=[];aiSavePendingFiles();aiRememberDraft('');
    const input=$('#aiChatInput');if(input)input.value='';
    renderAiPendingAttachments();aiRenderCombined();toast('История очищена');
  }catch(e){toast(e.message,true);}
}
window.clearAiChat=clearAiChat;

function useLocalAi(){localStorage.removeItem('noxisAiServer');const target=$('#aiChatTarget');if(target)target.textContent='Это устройство';loadAiServers();loadAiEngine();toast('Выбрано это устройство');}
window.useLocalAi=useLocalAi;
function aiChatKey(event){if(event.key==='Enter'&&!event.shiftKey){event.preventDefault();aiSendMessage();}}
window.aiChatKey=aiChatKey;

async function aiCancelGeneration(){
  const id=aiActiveJobId();if(!id)return;
  try{const r=await post('/api/noxis/ai/chat/cancel',{job_id:id});if(r.job)aiChatLiveJob=r.job;aiRenderCombined();}
  catch(e){toast(e.message,true);}
}
window.aiCancelGeneration=aiCancelGeneration;

async function aiSendMessage(){
  if(aiChatBusy)return;
  const input=$('#aiChatInput');
  const text=String(input?.value??aiDraft()).trim();
  const attachmentObjects=[...aiChatAttachments];
  const attachments=attachmentObjects.map(x=>String(x.token||'')).filter(Boolean);
  if(!text&&!attachments.length)return toast('Введите сообщение или добавьте файл',true);
  aiStopPolling();
  aiSetActiveJobId('');
  aiChatLiveJob=null;
  aiChatBusy=true;aiUpdateJobUi();
  const status=$('#aiChatState');if(status)status.textContent=`Запуск → ${aiTargetLabel()}`;
  try{
    const r=await post('/api/noxis/ai/chat/start',{chat_id:aiChatId(),message:text,attachments,server:aiTargetKey()});
    if(!r.job?.id)throw new Error('Backend не вернул ID задачи ИИ');
    aiChatLiveJob={...r.job,user_attachments:r.job.user_attachments?.length?r.job.user_attachments:attachmentObjects};
    aiSetActiveJobId(r.job.id);
    if(input)input.value='';aiRememberDraft('');
    aiChatAttachments=[];aiSavePendingFiles();renderAiPendingAttachments();
    aiRenderCombined();
    if(typeof refreshJobs==='function')refreshJobs();
    aiStartJobFeed(80);
  }catch(e){
    aiChatBusy=false;aiChatLiveJob={status:'error',phase:'Не удалось запустить запрос',error:e.message,content:'',user_message:text,user_attachments:attachmentObjects,server:aiTargetLabel(),started_at:Date.now()/1000};
    aiRenderCombined();toast(e.message,true);
  }
}
window.aiSendMessage=aiSendMessage;

let aiEngineInstallBusy=false;
async function installAiEngine(){
  if(aiEngineInstallBusy)return;
  aiEngineInstallBusy=true;
  const buttons=[...document.querySelectorAll('[data-ai-engine-install]')];
  buttons.forEach(b=>{b.disabled=true;b.dataset.oldText=b.textContent;b.textContent='Устанавливаю…';});
  const status=$('#aiChatState');
  if(status)status.textContent='Загружаю официальный llama.cpp и устанавливаю локальный движок…';
  try{
    const r=await post('/api/noxis/ai/engine/install',{});
    if(r.path&&$('#aiLlamaPath'))$('#aiLlamaPath').value=r.path;
    toast(r.message||'Локальный движок установлен');
    await loadAiEngine();
  }catch(e){
    toast(e.message,true);
    if(status)status.textContent=e.message;
  }finally{
    aiEngineInstallBusy=false;
    buttons.forEach(b=>{b.disabled=false;b.textContent=b.dataset.oldText||'Установить локальный движок';});
  }
}
window.installAiEngine=installAiEngine;

async function loadAiEngine(){
  const out=$('#aiEngineState');
  if(!out)return;
  if(aiTargetKey()){
    out.innerHTML=`<div class="ai-engine-line"><span class="server-led"></span><div><b>Удалённый NØXIS AI</b><small>${esc(aiTargetKey())}</small></div></div>`;
    return;
  }
  out.innerHTML='<div class="muted">Проверяю локальный inference engine…</div>';
  try{
    const r=await api('/api/noxis/ai/engine?probe=1');
    let title='Локальный движок не найден';
    let detail='Установите llama.cpp одной кнопкой или выберите NØXIS AI-сервер.';
    let cls='bad';
    let action='';
    if(r.ready){title=`Готов: ${r.mode||'local'}`;detail=`${r.endpoint||r.running_endpoint||''}${r.endpoint_model?` · ${r.endpoint_model}`:''}${r.companion_module?` · модуль ${r.companion_module}`:''}`;cls='ok';}
    else if(r.bundled_android&&r.llama_server_found){title='Встроенный llama.cpp готов';detail='Android arm64 CPU runtime находится внутри APK и запустится при первом сообщении.';cls='ok';}
    else if(r.configured_endpoint){title='Endpoint настроен';detail=r.configured_endpoint;cls='warn';}
    else if(r.llama_server_found&&r.runner_compatible){title='llama-server найден';detail='Запустится автоматически при первом сообщении.';cls='warn';}
    else if(r.llama_server_found){title='llama-server установлен';detail=r.active_model?'Для автозапуска выберите GGUF-модель.':'Загрузите и выберите GGUF-модель.';cls='warn';}
    else if(r.active_model&&!r.runner_compatible){title='Модель выбрана, нужен совместимый backend';detail=`${r.active_model} · ${String(r.active_format||'').toUpperCase()}`;}
    if(!r.llama_server_found&&r.installer_supported){action='<button class="btn small" data-ai-engine-install onclick="installAiEngine()">Установить llama.cpp</button>';}
    out.innerHTML=`<div class="ai-engine-line ${cls}"><span class="server-led"></span><div><b>${esc(title)}</b><small>${esc(detail)}</small></div>${action}</div>`;
  }catch(e){out.innerHTML=`<div class="ai-engine-line bad"><span class="server-led"></span><div><b>Ошибка проверки</b><small>${esc(e.message)}</small></div></div>`;}
}
window.loadAiEngine=loadAiEngine;

const _oldLoadAiServers=loadAiServers;
loadAiServers=async function(){
  await _oldLoadAiServers();
  const target=$('#aiChatTarget');
  if(target)target.textContent=aiTargetLabel();
};
window.loadAiServers=loadAiServers;

selectAiServer=function(key){
  localStorage.noxisAiServer=String(key||'');
  loadAiServers();
  loadAiEngine();
  const target=$('#aiChatTarget');if(target)target.textContent=aiTargetLabel();
  toast('ИИ-сервер выбран');
};
window.selectAiServer=selectAiServer;

loadModels=async function(){
  try{
    const r=await api('/api/noxis/ai/models');
    const cfg=r.config||{};
    const models=r.models||[];
    renderExternalModels(r.external||{});
    startAiExternalPolling();
    const root=$('#modelsOut');
    if(root){
      const primaries=models.filter(m=>m.role!=='aux');
      const attached=new Set();
      const modelRows=primaries.map(m=>{
        const companions=Array.isArray(m.companions)?m.companions:[];
        companions.forEach(x=>attached.add(String(x.token||'')));
        const modules=companions.length?`<div class="model-companions">${companions.map(x=>`<span class="model-companion ${x.kind==='projector'?'projector':''}"><b>${x.kind==='projector'?'MMProj':'AUX'}</b> ${esc(x.name)}${x.auto_attached?' · авто':''}</span>`).join('')}</div>`:'';
        return `<label class="model-card ${m.active?'active':''}"><input type="radio" name="model" value="${esc(m.token)}" ${m.active?'checked':''}><span class="model-orb">✦</span><span class="grow"><b>${esc(m.name)}</b><small>${esc(String(m.format||'').toUpperCase())} · модель${m.bundle?` · ${esc(m.bundle)}`:''} · ${esc(m.size_human)} · ${esc(m.modified)}</small>${modules}</span>${m.active?badge('ACTIVE','ok'):companions.length?badge(`+${companions.length} MODULE`,'ok'):''}</label>`;
      });
      const orphanRows=models.filter(m=>m.role==='aux'&&!attached.has(String(m.token||''))).map(m=>`<div class="model-card aux"><span class="model-orb">◇</span><span class="grow"><b>${esc(m.name)}</b><small>${esc(String(m.format||'').toUpperCase())} · дополнительный модуль${m.bundle?` · ${esc(m.bundle)}`:''} · ${esc(m.size_human)}</small><small class="warn-text">Модуль пока не удалось однозначно связать с моделью.</small></span>${badge('AUX')}</div>`);
      root.innerHTML=[...modelRows,...orphanRows].join('')||empty('✦','Файлов моделей нет','Загрузите GGUF/ONNX или другой комплект. Для GGUF NØXIS умеет автоматически запускать llama-server.');
    }
    const set=(id,v)=>{const el=$(id);if(el)el.value=v??'';};
    set('#aiContext',cfg.ai_context_size||4096);
    set('#aiThreads',cfg.ai_threads||Math.max(1,navigator.hardwareConcurrency||4));
    set('#aiGpu',cfg.ai_gpu_layers||0);
    set('#aiServerName',cfg.ai_server_name||'NØXIS AI');
    set('#aiMaxClients',cfg.ai_max_clients||1);
    set('#aiEndpoint',cfg.ai_endpoint_url||'');
    set('#aiEndpointModel',cfg.ai_endpoint_model||'');
    set('#aiTemperature',cfg.ai_temperature??0.7);
    set('#aiMaxTokens',cfg.ai_max_tokens||2048);
    set('#aiEnginePort',cfg.ai_engine_port||18092);
    set('#aiLlamaPath',cfg.ai_llama_server_path||'');
    const sys=$('#aiSystemPrompt');if(sys)sys.value=cfg.ai_system_prompt||'Ты локальный ассистент NØXIS. Отвечай по существу и учитывай приложенные файлы.';
    const server=$('#aiServerEnabled');if(server)server.checked=!!cfg.ai_server_enabled;
    const auto=$('#aiAutoStart');if(auto)auto.checked=cfg.ai_auto_start_engine!==false;
    await Promise.all([loadAiServers(),loadAiChat(),loadAiEngine(),loadAiDiagnostics(false)]);
    aiSetActivationMode(aiActivationMode);
  }catch(e){toast(e.message,true);}
};
window.loadModels=loadModels;

saveAi=async function(){
  try{
    const checked=$('input[name=model]:checked');
    await post('/api/noxis/ai/settings',{
      ai_model_token:checked?.value||'',
      ai_context_size:Number($('#aiContext')?.value||4096),
      ai_threads:Number($('#aiThreads')?.value||4),
      ai_gpu_layers:Number($('#aiGpu')?.value||0),
      ai_server_name:String($('#aiServerName')?.value||'NØXIS AI'),
      ai_max_clients:Number($('#aiMaxClients')?.value||1),
      ai_server_enabled:!!$('#aiServerEnabled')?.checked,
      ai_endpoint_url:String($('#aiEndpoint')?.value||'').trim(),
      ai_endpoint_model:String($('#aiEndpointModel')?.value||'').trim(),
      ai_system_prompt:String($('#aiSystemPrompt')?.value||'').trim(),
      ai_temperature:Number($('#aiTemperature')?.value||0.7),
      ai_max_tokens:Number($('#aiMaxTokens')?.value||2048),
      ai_auto_start_engine:!!$('#aiAutoStart')?.checked,
      ai_llama_server_path:String($('#aiLlamaPath')?.value||'').trim(),
      ai_lmstudio_api_token:String($('#aiLmStudioToken')?.value||'').trim(),
      ai_engine_port:Number($('#aiEnginePort')?.value||18092),
    });
    toast('AI-настройки сохранены');
    await loadModels();
  }catch(e){toast(e.message,true);}
};
window.saveAi=saveAi;

let aiActivationMode=String(localStorage.noxisAiActivationMode||'auto');
if(!['auto','endpoint','llama'].includes(aiActivationMode))aiActivationMode='auto';

function aiSetActivationMode(mode){
  aiActivationMode=['auto','endpoint','llama'].includes(String(mode))?String(mode):'auto';
  localStorage.noxisAiActivationMode=aiActivationMode;
  document.querySelectorAll('[data-ai-activation-mode]').forEach(el=>el.classList.toggle('active',el.dataset.aiActivationMode===aiActivationMode));
  const hint=$('#aiActivationHint');
  if(hint){
    hint.textContent=aiActivationMode==='endpoint'?'Подключиться к уже запущенному ИИ на этом или другом устройстве.':aiActivationMode==='llama'?'Запустить выбранную локальную модель средствами NØXIS.':'NØXIS сам выберет доступный способ запуска и подключения.';
  }
}
window.aiSetActivationMode=aiSetActivationMode;

function aiActivationPayload(){
  return {
    mode:aiActivationMode,
    ai_endpoint_url:String($('#aiEndpoint')?.value||'').trim(),
    ai_endpoint_model:String($('#aiEndpointModel')?.value||'').trim(),
    ai_llama_server_path:String($('#aiLlamaPath')?.value||'').trim(),
      ai_lmstudio_api_token:String($('#aiLmStudioToken')?.value||'').trim(),
    ai_context_size:Number($('#aiContext')?.value||4096),
    ai_threads:Number($('#aiThreads')?.value||Math.max(1,navigator.hardwareConcurrency||4)),
    ai_gpu_layers:Number($('#aiGpu')?.value||0),
    ai_engine_port:Number($('#aiEnginePort')?.value||18092),
  };
}

function aiRenderDiagnostics(r){
  const out=$('#aiActivationState');if(!out)return;
  const steps=Array.isArray(r?.steps)?r.steps:Array.isArray(r?.diagnostics?.steps)?r.diagnostics.steps:[];
  const log=String(r?.log_tail||r?.diagnostics?.log_tail||'').trim();
  const parts=steps.map(step=>`<div class="nx-ai-step ${step.ok?'ok':'bad'}"><b>${step.ok?'✓':'×'} ${esc(step.title||step.id||'Проверка')}</b><div class="muted">${esc(step.detail||'')}</div></div>`);
  if(log)parts.push(`<details class="nx-ai-step"><summary>Последние строки диагностики endpoint</summary><pre class="ai-code"><code>${esc(log.slice(-5000))}</code></pre></details>`);
  out.innerHTML=parts.join('')||'<div class="muted">Диагностика пока не запускалась.</div>';
}

async function loadAiDiagnostics(deep=false){
  const out=$('#aiActivationState');if(out)out.innerHTML='<div class="muted">Проверяю внешний AI endpoint, модель, авторизацию и доступность API…</div>';
  try{const r=await api('/api/noxis/ai/diagnostics?deep='+(deep?'1':'0'));aiRenderDiagnostics(r);return r;}catch(e){if(out)out.innerHTML=`<div class="nx-ai-step bad"><b>Ошибка диагностики</b><div class="muted">${esc(e.message)}</div></div>`;return null;}
}
window.loadAiDiagnostics=loadAiDiagnostics;

async function aiActivateEngine(restart=false){
  const out=$('#aiActivationState');if(out)out.innerHTML='<div class="muted">Сохраняю параметры и устанавливаю устойчивое соединение с inference engine…</div>';
  try{
    const checked=$('input[name=model]:checked');
    await post('/api/noxis/ai/settings',{
      ai_model_token:checked?.value||'',
      ai_endpoint_url:String($('#aiEndpoint')?.value||'').trim(),
      ai_endpoint_model:String($('#aiEndpointModel')?.value||'').trim(),
      ai_llama_server_path:String($('#aiLlamaPath')?.value||'').trim(),
      ai_lmstudio_api_token:String($('#aiLmStudioToken')?.value||'').trim(),
      ai_context_size:Number($('#aiContext')?.value||4096),
      ai_threads:Number($('#aiThreads')?.value||4),
      ai_gpu_layers:Number($('#aiGpu')?.value||0),
      ai_engine_port:Number($('#aiEnginePort')?.value||18092),
      ai_auto_start_engine:aiActivationMode!=='endpoint',
    });
    const r=await post(restart?'/api/noxis/ai/engine/restart':'/api/noxis/ai/activate',aiActivationPayload());
    aiRenderDiagnostics(r.diagnostics||r);
    toast(r.ready?`ИИ активирован: ${r.resolved_mode||r.mode||'ready'}`:'ИИ настроен, но endpoint пока не готов',!r.ready);
    await loadAiEngine();
  }catch(e){
    if(out)out.innerHTML=`<div class="nx-ai-step bad"><b>Активация не завершена</b><div class="muted">${esc(e.message)}</div></div>`;
    toast(e.message,true);
    await loadAiDiagnostics(false);
  }
}
window.aiActivateEngine=aiActivateEngine;

function aiActivationWizard(){
  return `<div class="ai-activation-card"><div class="ai-activation-head"><div><div class="eyebrow">AI STATUS</div><h3>Запуск ИИ</h3><div id="aiActivationHint" class="muted"></div></div><button class="btn small secondary" onclick="loadAiDiagnostics(true)">Проверить</button></div><div class="nx-ai-modes ai-mode-tabs"><button class="nx-ai-mode ${aiActivationMode==='auto'?'active':''}" data-ai-activation-mode="auto" onclick="aiSetActivationMode('auto')">Авто</button><button class="nx-ai-mode ${aiActivationMode==='endpoint'?'active':''}" data-ai-activation-mode="endpoint" onclick="aiSetActivationMode('endpoint')">Подключение</button><button class="nx-ai-mode ${aiActivationMode==='llama'?'active':''}" data-ai-activation-mode="llama" onclick="aiSetActivationMode('llama')">Локально</button></div><div class="row ai-activation-actions"><button class="btn" onclick="aiActivateEngine(false)">Активировать</button><button class="btn secondary" onclick="aiActivateEngine(true)">Перезапустить</button></div><details class="ai-diagnostics-fold"><summary><span>Состояние и диагностика</span><i>⌄</i></summary><div id="aiActivationState" class="nx-ai-diagnostics"><div class="muted">Готов к проверке.</div></div></details></div>`;
}
window.aiActivationWizard=aiActivationWizard;

function aiFold(title,subtitle,content,{open=false,icon='◇',wide=false}={}){
  return `<details class="ai-fold ${wide?'wide':''}" ${open?'open':''}><summary><span class="ai-fold-icon">${icon}</span><span class="ai-fold-title"><b>${esc(title)}</b><small>${esc(subtitle)}</small></span><span class="ai-fold-chevron">⌄</span></summary><div class="ai-fold-body">${content}</div></details>`;
}
window.aiFold=aiFold;

function aiChatPanel(){
  return panel(`<div class="ai-chat-head"><div><div class="eyebrow">CHAT <span id="aiChatLiveIndicator" class="ai-live-indicator">IDLE</span></div><h3>NØXIS AI</h3><small class="muted">Текущий узел: <b id="aiChatTarget">${esc(aiTargetLabel())}</b></small></div><div class="row"><button id="aiChatStop" class="btn small danger" onclick="aiCancelGeneration()" hidden>Остановить</button><button class="btn small secondary" onclick="useLocalAi()">Это устройство</button><button class="btn small secondary" onclick="clearAiChat()">Очистить</button></div></div><div id="aiEngineState" class="ai-engine-state"></div><div id="aiChatMessages" class="ai-chat-messages">${empty('✦','Новый диалог','Напишите сообщение или добавьте файл.')}</div><div id="aiPendingFiles" class="ai-pending-files"></div><div class="progress ai-chat-progress"><i id="aiChatUploadProgress" style="width:0"></i></div><div class="ai-composer"><label class="ai-attach" title="Добавить файлы"><input type="file" multiple hidden onchange="aiAttachFiles(this.files);this.value=''"><span>＋</span></label><textarea id="aiChatInput" class="textarea" rows="2" placeholder="Сообщение… Shift+Enter — новая строка" oninput="aiRememberDraft(this.value)" onkeydown="aiChatKey(event)">${esc(aiDraft())}</textarea><button id="aiChatSend" class="btn ai-send" onclick="aiSendMessage()">Отправить</button></div><div id="aiChatState" class="muted ai-chat-state">Готов к работе.</div>`,'ai-chat-panel');
}
window.aiChatPanel=aiChatPanel;

modelsView=function(){
  const models=aiFold('Модели','Автопоиск LM Studio / Ollama и локальные модели',`<div class="ai-external-runtime"><div class="row between"><div><b>LM Studio / Ollama</b><small class="muted">Список обновляется автоматически.</small></div><button class="btn small secondary" onclick="refreshExternalAiModels(false)">Обновить</button></div><div id="externalModelsOut" class="mt"></div></div><div class="ai-local-model-divider"><span>Модели NØXIS</span></div><label class="model-upload"><input type="file" multiple hidden onchange="uploadModels(this.files);this.value=''"><span>✦</span><div><b>Добавить модель</b><small>Можно выбрать модель и дополнительные файлы вместе.</small><div class="progress"><i id="aiUploadProgress" style="width:0"></i></div></div></label><div id="modelsOut" class="model-list mt"></div>`,{open:true,icon:'✦'});
  const generation=aiFold('Производительность','Контекст, CPU, GPU и параметры ответа',`<div class="form two">${field('Контекст',input('aiContext','','number','4096'))}${field('Потоки CPU',input('aiThreads','','number',navigator.hardwareConcurrency||4))}${field('Слои GPU',input('aiGpu','','number','0'))}${field('Макс. токенов ответа',input('aiMaxTokens','','number','2048'))}${field('Temperature',input('aiTemperature','','number','0.7'))}</div>`,{icon:'⚡'});
  const engine=aiFold('Подключение и запуск','Редко используемые параметры движка',`<div class="form two">${field('Адрес ИИ',input('aiEndpoint','http://127.0.0.1:1234/v1'),'Оставьте пустым для автоматического выбора')}${field('Имя модели',input('aiEndpointModel',''),'Можно оставить пустым')}${field('Порт локального ИИ',input('aiEnginePort','','number','18092'))}${field('Путь к llama-server',input('aiLlamaPath',''),'Необязательно')}${field('LM Studio API token',input('aiLmStudioToken','','password',''),'Только если вы включили авторизацию API в LM Studio')}</div><label class="check-row"><input id="aiAutoStart" type="checkbox" checked><span><b>Автоматический запуск локальной модели</b><small>NØXIS запустит её при необходимости.</small></span></label><button class="btn secondary" data-ai-engine-install onclick="installAiEngine()">Установить / проверить движок</button>`,{icon:'⌁'});
  const prompt=aiFold('Поведение ассистента','Системная инструкция для ответов',`${field('Системный промпт','<textarea id="aiSystemPrompt" class="textarea" rows="4"></textarea>')}`,{icon:'◇'});
  const server=aiFold('AI этого устройства','Доступ к модели с других устройств NØXIS',`<div class="form two">${field('Имя устройства',input('aiServerName','NØXIS AI'))}${field('Одновременные подключения',input('aiMaxClients','','number','1'))}</div><label class="check-row"><input id="aiServerEnabled" type="checkbox"><span><b>Разрешить подключение</b><small>Модель станет доступна вашим устройствам в локальной сети.</small></span></label>`,{icon:'⌘'});
  const manualAi=String(localStorage.noxisAiManualTarget||'');
  const peers=aiFold('Другие устройства','LAN, Tailscale, Radmin VPN и другие доступные сети',`<div class="row between"><span class="muted">Доступные устройства</span><button class="btn small secondary" onclick="loadAiServers()">Обновить</button></div><div class="row mt ai-manual-connect"><input id="aiManualTarget" class="input" value="${esc(manualAi)}" placeholder="IP, имя устройства или IP:порт" onkeydown="if(event.key==='Enter'){event.preventDefault();connectAiManual()}"><button class="btn secondary" onclick="connectAiManual()">Найти</button><button class="btn ghost" onclick="clearAiManual()">Очистить</button></div><div id="aiServersOut" class="ai-server-grid mt"></div>`,{icon:'◌',wide:true});
  return `${section('AI','Чат и локальные модели в одном компактном рабочем пространстве.')}<div class="ai-workbench"><div class="ai-workbench-chat">${aiChatPanel()}</div><aside class="ai-workbench-side">${aiActivationWizard()}${models}</aside></div><div class="ai-fold-grid">${generation}${engine}${prompt}${server}${peers}</div><div class="ai-save-dock"><div><b>Настройки AI</b><small>Изменения применяются одной кнопкой.</small></div><button class="btn" onclick="saveAi()">Сохранить</button></div>`;
};
window.modelsView=modelsView;

/* v0.6.7 remote-only AI control plane. These overrides intentionally replace
   the historical managed llama.cpp/model-loader UI without touching chat/LAN relay. */
let noxisRemoteAiConfig={};
renderExternalModels=function(catalog){
  const root=$('#externalModelsOut');if(!root)return;
  const providers=Array.isArray(catalog?.providers)?catalog.providers:[];
  const models=Array.isArray(catalog?.models)?catalog.models:[];
  const selected=String(noxisRemoteAiConfig.ai_endpoint_model||'');
  const connected=providers.filter(p=>p?.connected);
  if(!connected.length){root.innerHTML=`<div class="ai-runtime-empty"><span>◌</span><div><b>LM Studio / Ollama не обнаружены</b><small>Запустите API на ПК или задайте URL вручную. NØXIS больше не запускает inference runtime сам.</small></div></div>`;return;}
  root.innerHTML=`<div class="row ai-runtime-head">${connected.map(p=>`<span class="ai-runtime-provider on"><i></i>${esc(p.title||p.provider)} · ${esc(p.endpoint||'')}</span>`).join('')}</div><div class="ai-external-model-grid">${models.map(m=>`<button class="ai-external-model ${selected===String(m.id)?'loaded':''}" onclick="switchExternalAiModel(${jsarg(m.provider)},${jsarg(m.id)})"><span class="model-orb">✦</span><span class="grow"><b>${esc(m.name)}</b><small>${esc((m.provider==='lmstudio'?'LM Studio':'Ollama')+(m.params?' · '+m.params:'')+(m.quant?' · '+m.quant:'')+(m.size?' · '+fmtBytes(m.size):''))}</small></span>${selected===String(m.id)?badge('SELECTED','ok'):'<span class="ai-model-load-hint">Выбрать</span>'}</button>`).join('')||'<div class="muted">API доступен, но список моделей пуст.</div>'}</div>`;
};
window.renderExternalModels=renderExternalModels;
switchExternalAiModel=async function(provider,model){try{const r=await post('/api/noxis/ai/external-model/switch',{provider,model});noxisRemoteAiConfig.ai_endpoint_model=model;noxisRemoteAiConfig.ai_endpoint_url=r.endpoint||noxisRemoteAiConfig.ai_endpoint_url;toast(`Выбрана модель: ${model}`);await loadModels();}catch(e){toast(e.message,true)}};
window.switchExternalAiModel=switchExternalAiModel;
unloadExternalAiModels=async function(){try{await post('/api/noxis/ai/external-model/unload',{});noxisRemoteAiConfig.ai_endpoint_model='';toast('Выбор модели очищен');await loadModels();}catch(e){toast(e.message,true)}};
window.unloadExternalAiModels=unloadExternalAiModels;

loadAiEngine=async function(){
  const out=$('#aiEngineState');if(!out)return;
  try{const r=await api('/api/noxis/ai/engine?probe=1',{timeoutMs:4500});const ready=!!r.ready;out.innerHTML=`<div class="ai-engine-line ${ready?'ok':'warn'}"><span class="server-led"></span><div><b>${ready?'AI endpoint готов':'AI endpoint не подключён'}</b><small>${esc(r.endpoint||r.configured_endpoint||r.probe_error||'LM Studio/Ollama autodetect или ручной URL')}</small></div>${ready&&r.endpoint_model?badge(r.endpoint_model,'ok'):''}</div>`;}catch(e){out.innerHTML=`<div class="ai-engine-line bad"><span class="server-led"></span><div><b>Ошибка проверки AI API</b><small>${esc(e.message)}</small></div></div>`;}
};
window.loadAiEngine=loadAiEngine;

aiActivationMode=String(localStorage.noxisAiActivationMode||'auto');
if(!['auto','endpoint','lmstudio','ollama'].includes(aiActivationMode))aiActivationMode='auto';
aiSetActivationMode=function(mode){aiActivationMode=['auto','endpoint','lmstudio','ollama'].includes(String(mode))?String(mode):'auto';localStorage.noxisAiActivationMode=aiActivationMode;document.querySelectorAll('[data-ai-activation-mode]').forEach(el=>el.classList.toggle('active',el.dataset.aiActivationMode===aiActivationMode));const hint=$('#aiActivationHint');if(hint)hint.textContent=aiActivationMode==='endpoint'?'Использовать указанный OpenAI-compatible URL.':aiActivationMode==='lmstudio'?'Подключиться к LM Studio API.':aiActivationMode==='ollama'?'Подключиться к Ollama OpenAI-compatible API.':'Автоматически найти LM Studio или Ollama на этом устройстве.';};
window.aiSetActivationMode=aiSetActivationMode;
function aiActivationPayload(){return {mode:aiActivationMode,ai_provider_mode:aiActivationMode,ai_endpoint_url:String($('#aiEndpoint')?.value||'').trim(),ai_endpoint_model:String($('#aiEndpointModel')?.value||'').trim(),ai_api_token:String($('#aiApiToken')?.value||'').trim(),ai_lmstudio_url:String($('#aiLmStudioUrl')?.value||'').trim(),ai_ollama_url:String($('#aiOllamaUrl')?.value||'').trim(),ai_context_size:Number($('#aiContext')?.value||4096),ai_max_tokens:Number($('#aiMaxTokens')?.value||2048),ai_temperature:Number($('#aiTemperature')?.value||0.7)};}
aiActivateEngine=async function(){const out=$('#aiActivationState');if(out)out.innerHTML='<div class="muted">Проверяю внешний AI endpoint…</div>';try{const r=await post('/api/noxis/ai/activate',aiActivationPayload());aiRenderDiagnostics(r.diagnostics||r);toast(r.ready?`AI подключён: ${r.resolved_mode||r.mode}`:(r.error||'Endpoint сохранён, но пока недоступен'),!r.ready);await loadModels();}catch(e){if(out)out.innerHTML=`<div class="nx-ai-step bad"><b>Подключение не завершено</b><div class="muted">${esc(e.message)}</div></div>`;toast(e.message,true)}};
window.aiActivateEngine=aiActivateEngine;
aiActivationWizard=function(){return `<div class="ai-activation-card"><div class="ai-activation-head"><div><div class="eyebrow">REMOTE AI</div><h3>Подключение AI</h3><div id="aiActivationHint" class="muted">NØXIS не запускает модели самостоятельно.</div></div><button class="btn small secondary" onclick="loadAiDiagnostics(true)">Диагностика</button></div><div class="nx-ai-modes ai-mode-tabs"><button class="nx-ai-mode ${aiActivationMode==='auto'?'active':''}" data-ai-activation-mode="auto" onclick="aiSetActivationMode('auto')">Авто</button><button class="nx-ai-mode ${aiActivationMode==='lmstudio'?'active':''}" data-ai-activation-mode="lmstudio" onclick="aiSetActivationMode('lmstudio')">LM Studio</button><button class="nx-ai-mode ${aiActivationMode==='ollama'?'active':''}" data-ai-activation-mode="ollama" onclick="aiSetActivationMode('ollama')">Ollama</button><button class="nx-ai-mode ${aiActivationMode==='endpoint'?'active':''}" data-ai-activation-mode="endpoint" onclick="aiSetActivationMode('endpoint')">URL</button></div><div class="row ai-activation-actions"><button class="btn" onclick="aiActivateEngine()">Подключить / проверить</button></div><details class="ai-diagnostics-fold"><summary><span>Состояние и диагностика</span><i>⌄</i></summary><div id="aiActivationState" class="nx-ai-diagnostics"><div class="muted">Готов к проверке.</div></div></details></div>`;};
window.aiActivationWizard=aiActivationWizard;

loadModels=async function(){
  try{const r=await api('/api/noxis/ai/models');const cfg=r.config||{};noxisRemoteAiConfig=cfg;renderExternalModels(r.external||{});const set=(id,v)=>{const el=$(id);if(el)el.value=v??'';};set('#aiContext',cfg.ai_context_size||4096);set('#aiServerName',cfg.ai_server_name||'NØXIS AI');set('#aiMaxClients',cfg.ai_max_clients||1);set('#aiEndpoint',cfg.ai_endpoint_url||'');set('#aiEndpointModel',cfg.ai_endpoint_model||'');set('#aiLmStudioUrl',cfg.ai_lmstudio_url||'http://127.0.0.1:1234/v1');set('#aiOllamaUrl',cfg.ai_ollama_url||'http://127.0.0.1:11434/v1');set('#aiTemperature',cfg.ai_temperature??0.7);set('#aiMaxTokens',cfg.ai_max_tokens||2048);const sys=$('#aiSystemPrompt');if(sys)sys.value=cfg.ai_system_prompt||'Ты ассистент NØXIS. Отвечай по существу и учитывай приложенные файлы.';const server=$('#aiServerEnabled');if(server)server.checked=!!cfg.ai_server_enabled;aiActivationMode=String(cfg.ai_provider_mode||aiActivationMode||'auto');if(!['auto','endpoint','lmstudio','ollama'].includes(aiActivationMode))aiActivationMode='auto';await Promise.all([loadAiServers(),loadAiChat(),loadAiEngine(),loadAiDiagnostics(false)]);aiSetActivationMode(aiActivationMode);}catch(e){toast(e.message,true);}
};
window.loadModels=loadModels;
saveAi=async function(){try{const payload={ai_provider_mode:aiActivationMode,ai_context_size:Number($('#aiContext')?.value||4096),ai_server_name:String($('#aiServerName')?.value||'NØXIS AI'),ai_max_clients:Number($('#aiMaxClients')?.value||1),ai_server_enabled:!!$('#aiServerEnabled')?.checked,ai_endpoint_url:String($('#aiEndpoint')?.value||'').trim(),ai_endpoint_model:String($('#aiEndpointModel')?.value||'').trim(),ai_api_token:String($('#aiApiToken')?.value||'').trim(),ai_lmstudio_url:String($('#aiLmStudioUrl')?.value||'').trim(),ai_ollama_url:String($('#aiOllamaUrl')?.value||'').trim(),ai_system_prompt:String($('#aiSystemPrompt')?.value||'').trim(),ai_temperature:Number($('#aiTemperature')?.value||0.7),ai_max_tokens:Number($('#aiMaxTokens')?.value||2048)};await post('/api/noxis/ai/settings',payload);toast('AI-настройки сохранены');await loadModels();}catch(e){toast(e.message,true)}};
window.saveAi=saveAi;

modelsView=function(){
  const connection=aiFold('AI endpoint','NØXIS только подключается к внешнему runtime; локальный запуск моделей удалён.',`<div class="form two">${field('OpenAI-compatible URL',input('aiEndpoint','http://127.0.0.1:1234/v1'),'LM Studio, Ollama, OpenAI-compatible сервер или URL ПК')}${field('Модель',input('aiEndpointModel',''),'Можно выбрать ниже из autodetect')}${field('API token',input('aiApiToken','','password',''),'Bearer token; оставьте пустым, если сервер без авторизации')}${field('LM Studio URL',input('aiLmStudioUrl','http://127.0.0.1:1234/v1'))}${field('Ollama URL',input('aiOllamaUrl','http://127.0.0.1:11434/v1'))}${field('Контекст',input('aiContext','','number','4096'))}${field('Макс. токенов ответа',input('aiMaxTokens','','number','2048'))}${field('Temperature',input('aiTemperature','','number','0.7'))}</div><div class="row between mt"><div><b>Обнаруженные модели</b><small class="muted">Только выбор. NØXIS не загружает и не выгружает модели в LM Studio/Ollama.</small></div><button class="btn small secondary" onclick="refreshExternalAiModels(false)">Обновить</button></div><div id="externalModelsOut" class="mt"></div>`,{open:true,icon:'⌁'});
  const prompt=aiFold('Поведение ассистента','Системная инструкция для ответов',`${field('Системный промпт','<textarea id="aiSystemPrompt" class="textarea" rows="4"></textarea>')}`,{icon:'◇'});
  const server=aiFold('AI relay этого устройства','Телефон может подключиться к ПК NØXIS и использовать AI endpoint, к которому подключён ПК.',`<div class="form two">${field('Имя устройства',input('aiServerName','NØXIS AI'))}${field('Одновременные подключения',input('aiMaxClients','','number','1'))}</div><label class="check-row"><input id="aiServerEnabled" type="checkbox"><span><b>Разрешить NØXIS AI relay</b><small>Публикует узел в LAN; inference остаётся на внешнем LM Studio/Ollama/OpenAI-compatible сервере.</small></span></label>`,{icon:'⌘'});
  const manualAi=String(localStorage.noxisAiManualTarget||'');
  const peers=aiFold('Другие NØXIS AI узлы','LAN, Tailscale, Radmin VPN и другие доступные сети',`<div class="row between"><span class="muted">Доступные устройства</span><button class="btn small secondary" onclick="loadAiServers()">Обновить</button></div><div class="row mt ai-manual-connect"><input id="aiManualTarget" class="input" value="${esc(manualAi)}" placeholder="IP, имя устройства или IP:порт" onkeydown="if(event.key==='Enter'){event.preventDefault();connectAiManual()}"><button class="btn secondary" onclick="connectAiManual()">Найти</button><button class="btn ghost" onclick="clearAiManual()">Очистить</button></div><div id="aiServersOut" class="ai-server-grid mt"></div>`,{icon:'◌',wide:true});
  return `${section('AI','Remote-first: подключение к LM Studio, Ollama или любому OpenAI-compatible API. На ПК NØXIS может отдать это подключение телефону через свой AI relay.')}<div class="ai-workbench"><div class="ai-workbench-chat">${aiChatPanel()}</div><aside class="ai-workbench-side">${aiActivationWizard()}${connection}</aside></div><div class="ai-fold-grid">${prompt}${server}${peers}</div><div class="ai-save-dock"><div><b>Настройки AI</b><small>Локальный model runner NØXIS отключён.</small></div><button class="btn" onclick="saveAi()">Сохранить</button></div>`;
};
window.modelsView=modelsView;


// v0.6.7 remote-only compatibility: old buttons/functions cannot resurrect the removed local runner.
installAiEngine=async function(){toast('Локальный AI runtime удалён. Подключите LM Studio, Ollama или OpenAI-compatible endpoint.',true);return {ok:false,remote_only:true};};
window.installAiEngine=installAiEngine;
uploadModels=async function(){toast('Загрузка локальных AI-моделей удалена. Модели управляются внешним AI runtime.',true);return;};
window.uploadModels=uploadModels;
