'use strict';
window.NoxisNative=(()=>{
 const pending=new Map();
 const windows=!!window.chrome?.webview;
 const android=!!window.NoxisFiles?.request;
 function receive(message){const data=typeof message==='string'?JSON.parse(message):message;const item=pending.get(data.id);if(!item)return;pending.delete(data.id);clearTimeout(item.timer);if(data.ok===false)item.reject(new Error(data.error||'Операция недоступна.'));else item.resolve(data);}
 if(windows)window.chrome.webview.addEventListener('message',event=>receive(event.data));
 function request(type,data={},objects=null){return new Promise((resolve,reject)=>{if(!windows&&!android){reject(new Error('Эта операция доступна в приложении NOXIS.'));return;}const id=crypto.randomUUID().replaceAll('-','');const timer=setTimeout(()=>{pending.delete(id);reject(new Error('Операция не завершена. Повторите действие.'));},30*60*1000);pending.set(id,{resolve,reject,timer});const message={...data,id,type};try{if(windows){if(objects)window.chrome.webview.postMessageWithAdditionalObjects(message,objects);else window.chrome.webview.postMessage(message);}else window.NoxisFiles.request(JSON.stringify(message));}catch(error){pending.delete(id);clearTimeout(timer);reject(error);}});}
 return {windows,android,available:windows||android,request,_receive:receive};
})();
