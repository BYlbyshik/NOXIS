'use strict';
window.NoxisHome=(()=>{
 const paths={key:'M7 14a5 5 0 1 1 4 4L4 25H0v-4l7-7m8-4h.01',plane:'M3 12 27 3l-8 24-5-10-11-5Zm11 5L27 3',cloud:'M8 23a7 7 0 0 1-1-14 9 9 0 0 1 17-1 7 7 0 0 1 0 15Z',grid:'M3 3h9v9H3zM18 3h9v9h-9zM3 18h9v9H3zM18 18h9v9h-9z',network:'M15 4v9m0 0L5 24m10-11 10 11M11 1h8v7h-8zM1 22h8v7H1zM21 22h8v7h-8z',tools:'m7 3 6 6-4 4-6-6a8 8 0 0 0 9 11l10 10 6-6-10-10A8 8 0 0 0 7 3',shield:'M15 2 27 7v9c0 7-12 13-12 13S3 23 3 16V7Zm-6 13 4 4 8-9'};
 const icon=name=>`<svg viewBox="-2 -2 34 34" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="${paths[name]||paths.grid}"/></svg>`;
 const descriptions={
  'crypto-files':'Шифрование файлов и папок. Контейнеры, скрытые носители, пароли и удобное извлечение содержимого.',
  'crypto-text':'Зашифровать текст личным ключом или восстановить исходное сообщение.',
  'crypto-archives':'Создать и открыть защищённый контейнер, добавить файлы и извлечь содержимое.',
  'crypto-hidden':'Хранить зашифрованный контейнер внутри поддерживаемого файла-носителя.',
  'telegram-messenger':'Переписки, вложения и голосовые сообщения — прямо в NOXIS.',
  'telegram-export':'Сохранить историю чатов, каналов, сообщения и медиа локально.',
  'telegram-incremental':'Докачать новые сообщения и файлы в уже существующий экспорт.',
  'telegram-scanner':'Найти нужные чаты, сообщения и материалы доступных источников.',
  'telegram-sessions':'Войти в Telegram, добавить аккаунт и управлять своими сессиями.',
  'noxis-messenger':'Общение и обмен файлами через подключённый сервер NOXIS.',
  'noxis-cloud':'Зашифрованное хранилище, передача по частям и ссылки доступа к файлам.',
  'data-osint':'Изучать подтверждаемые связи и исследовать сохранённые данные.',
  'data-database':'Открывать локальные SQLite-базы, таблицы и содержимое экспортов.',
  'data-gallery':'Изображения, видео и другие скачанные материалы в одном месте.',
  'data-parser':'Выборочно разбирать локальные данные и результаты экспортов.',
  'youtube':'Скачать доступное видео или аудио по ссылке, выбрав качество и формат.',
  'ai-models':'Подключить свой совместимый AI-сервер или модели на локальном ПК.',
  'lan':'Обмениваться сообщениями и файлами между устройствами локальной сети.',
  'tasks':'Следить за длительными операциями, их прогрессом и результатами.',
  'statistics':'Просматривать накопленные показатели работы NOXIS.',
  'diagnostics':'Проверять конфигурацию, шифрование и доступность компонентов.',
  'noxis-updates':'Получать обновления через настроенный сервер с проверкой целостности.',
  'integration':'Настройки открытия файлов, быстрых действий и интеграции с системой.',
  'settings':'Подключения, производительность, внешний вид и перенос данных по разделам.',
  'system-console':'Смотреть журнал работы приложения и подробности диагностики.',
  'about':'Узнать версию, сборку и сведения об установленном приложении.'
 };
 const groups=[['ЗАЩИТА','Шифрование','key'],['TELEGRAM','Telegram','plane'],['NOXIS','Связь и облако','cloud'],['ДАННЫЕ','Данные и исследование','grid'],['СЕТЬ','Анализ сети','network'],['ИНСТРУМЕНТЫ','Инструменты','tools'],['СИСТЕМА','Приложение','shield']];

 function filter(value){
  const query=String(value||'').toLocaleLowerCase('ru').trim().split(/\s+/).filter(Boolean);
  let count=0;
  document.querySelectorAll('.home-catalog-group').forEach(group=>{
   let visible=0;
   group.querySelectorAll('.home-catalog-link').forEach(row=>{
    row.hidden=!query.every(word=>(group.dataset.title+' '+row.textContent).toLocaleLowerCase('ru').includes(word));
    if(!row.hidden){visible++;count++;}
   });
   group.hidden=!visible;
   if(query.length&&visible)group.open=true;
  });
  const empty=document.getElementById('homeSearchEmpty');if(empty)empty.hidden=count>0;
  const status=document.getElementById('homeSearchCount');if(status)status.textContent=query.length?`Найдено: ${count}`:'Все возможности';
 }
 function jump(index){
  const input=document.getElementById('homeSearch');if(input){input.value='';filter('');}
  const group=document.getElementById(`home-group-${index}`);if(!group)return;
  group.open=true;group.scrollIntoView({behavior:matchMedia('(prefers-reduced-motion: reduce)').matches?'auto':'smooth',block:'start'});
 }
 function view(){
  const sections=groups.map(([source,title,glyph],index)=>({title,glyph,index,items:nav.find(row=>row[0]===source)?.[1]||[]})).filter(group=>group.items.length);
  const total=sections.reduce((sum,group)=>sum+group.items.length,0);
  return `<div class="home-overview">
   <section class="home-hero"><div><div class="home-badge"><i></i>ЛИЧНОЕ ПРОСТРАНСТВО NOXIS</div><h1>Всё важное.<br><span>Под вашей защитой.</span></h1><p>Файлы, общение и ваши данные — в одном месте.</p></div><a class="home-explore" href="#homeDirectory" onclick="event.preventDefault();document.getElementById('homeDirectory').scrollIntoView({behavior:matchMedia('(prefers-reduced-motion: reduce)').matches?'auto':'smooth'});"><span>${total} разделов</span>Все возможности <b>↓</b></a></section>
   <div class="home-primary-grid">
    <article class="home-primary home-primary-crypto"><div class="home-card-surface" aria-hidden="true"></div><div class="home-card-art" aria-hidden="true"><img src="/noxis-static/assets/home-protection-v3.png" alt="" width="1254" height="1254" fetchpriority="high" decoding="async"></div><div class="home-primary-copy"><div class="home-card-label">01 / ЗАЩИТА ДАННЫХ</div><h2>Шифрование</h2><p>Важное остаётся вашим.<br>Файлы, папки и текст —<br>под личным ключом.</p><div class="home-card-tags"><span>Контейнеры</span><span>Скрытые блоки</span></div></div><div class="home-primary-actions"><button class="btn home-main-action" onclick="routeTo('crypto-files')">${icon('key')}Файлы и контейнеры <span>↗</span></button><button class="home-text-action" onclick="routeTo('crypto-text')">Зашифровать текст <span>→</span></button></div></article>
    <article class="home-primary home-primary-telegram"><div class="home-card-surface" aria-hidden="true"></div><div class="home-card-art" aria-hidden="true"><img src="/noxis-static/assets/home-telegram-v3.png" alt="" width="1254" height="1254" decoding="async"></div><div class="home-primary-copy"><div class="home-card-label">02 / ОБЩЕНИЕ БЕЗ ЛИШНЕГО</div><h2>Telegram</h2><p>Будьте ближе.<br>Переписки, файлы<br>и голосовые в NOXIS.</p><div class="home-card-tags"><span>Несколько аккаунтов</span><span>Экспорт</span></div></div><div class="home-primary-actions"><button class="btn home-tg-action" onclick="routeTo('telegram-messenger')">${icon('plane')}Открыть Telegram <span>↗</span></button><button class="home-text-action" onclick="routeTo('telegram-export')">Сохранить переписку <span>→</span></button></div></article>
   </div>
   <div class="home-connect-grid"><button class="home-connect-card" onclick="routeTo('noxis-cloud')"><span class="home-connect-icon">${icon('cloud')}</span><span><b>NOXIS Cloud</b><small>Личное облако. Зашифрованные файлы и ссылки доступа.</small></span><i>↗</i></button><button class="home-connect-card" onclick="routeTo('noxis-messenger')"><span class="home-connect-icon">${icon('plane')}</span><span><b>NOXIS Messenger</b><small>Ваш сервер. Общение и обмен файлами.</small></span><i>↗</i></button></div>
   <section class="home-directory" id="homeDirectory"><div class="home-directory-head"><div><div class="home-badge">БОЛЬШЕ ВОЗМОЖНОСТЕЙ</div><h2>Выберите свой инструмент</h2></div><label class="home-search">${icon('grid')}<input id="homeSearch" type="search" autocomplete="off" placeholder="Найти функцию…" aria-label="Поиск функций NOXIS" oninput="NoxisHome.filter(this.value)"></label></div>
    <nav class="home-jump" aria-label="Разделы возможностей">${sections.map(group=>`<button onclick="NoxisHome.jump(${group.index})">${group.title}</button>`).join('')}</nav><div class="home-catalog-caption"><span id="homeSearchCount" aria-live="polite">Все возможности</span><span>${total} разделов</span></div>
    <div class="home-catalog">${sections.map(group=>`<details class="home-catalog-group" data-title="${esc(group.title)}" id="home-group-${group.index}" open><summary><span class="home-group-icon">${icon(group.glyph)}</span><h3>${group.title}</h3><small>${group.items.length}</small><b>⌄</b></summary><div>${group.items.map(([id,glyph,name])=>`<button class="home-catalog-link" data-home-route="${id}" onclick="routeTo('${id}')"><span><b>${esc(name)}</b><small>${esc(descriptions[id]||'Откройте раздел для работы с его инструментами.')}</small></span><i>↗</i></button>`).join('')}</div></details>`).join('')}</div><p class="home-search-empty" id="homeSearchEmpty" hidden>Ничего не найдено. Попробуйте другое название или описание.</p>
   </section><footer class="home-footer"><span>NOXIS · Под вашим контролем.</span><button class="home-text-action" onclick="routeTo('about')">Версия и сборка →</button></footer>
  </div>`;
 }
 return {view,filter,jump};
})();
