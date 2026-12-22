/* ChatGEB: notificações sem conteúdo de mensagens em serviços externos. */
const scope=()=>new URL('./',self.registration.scope);
const labels={saude:'GEB Saúde',educacao:'GEB Educação',empresarial:'GEB Empresarial',inclusao:'GEB Inclusão',tecnologia:'GEB Tecnologia',eduarda:'Eduarda Bispo'};
const settingsCache='chatgeb-notification-settings-v1';
self.addEventListener('install',event=>event.waitUntil(self.skipWaiting()));
self.addEventListener('activate',event=>event.waitUntil(self.clients.claim()));
self.addEventListener('message',event=>{
 if(event.data?.type==='chatgeb:notification-role'){
  const role=event.data.role==='admin'?'admin':'chat';
  event.waitUntil(caches.open(settingsCache).then(cache=>cache.put(new URL('notification-role',scope()).href,new Response(role))));
 }
});
self.addEventListener('push',event=>{
 event.waitUntil((async()=>{
  const windows=await self.clients.matchAll({type:'window',includeUncontrolled:true});
  const active=windows.filter(client=>client.visibilityState==='visible' && new URL(client.url).origin===self.location.origin && new URL(client.url).pathname.startsWith(scope().pathname));
  for(const client of active)client.postMessage({type:'chatgeb:new-message'});
  let channel='',role='chat';
  try{
   const cache=await caches.open(settingsCache);
   const saved=await cache.match(new URL('notification-role',scope()).href);
   if(saved && (await saved.text())==='admin')role='admin';
   const url=new URL('api.php',scope());url.searchParams.set('action','notification_info');url.searchParams.set('role',role);
   const response=await fetch(url,{credentials:'same-origin',cache:'no-store'});
   if(response.ok){const info=await response.json();if(Object.hasOwn(labels,info.channel))channel=info.channel;}
  }catch(_){}
  const url=scope();
  if(role==='admin')url.searchParams.set('acesso','equipe');
  if(channel){url.searchParams.set('canal',channel);if(role==='chat')url.searchParams.set('abrir','conversa');}
  await self.registration.showNotification(channel?'ChatGEB · '+labels[channel]:'ChatGEB — Nova mensagem',{
   body:channel?'Toque para consultar esta área.':'Abra o ChatGEB para consultar o atendimento.',
   tag:'chatgeb-new-message',renotify:true,icon:'./icon-geb.svg',badge:'./icon-geb.svg',data:{url:url.href}
  });
 })());
});
self.addEventListener('notificationclick',event=>{
 event.notification.close();
 event.waitUntil((async()=>{
  const url=new URL(event.notification.data?.url||scope().href);
  const address=url.origin===self.location.origin && url.pathname.startsWith(scope().pathname)?url.href:scope().href;
  const tabs=await self.clients.matchAll({type:'window',includeUncontrolled:true});
  const existing=tabs.find(tab=>tab.url.startsWith(scope().href));
  if(existing){await existing.navigate(address);await existing.focus();}
  else await self.clients.openWindow(address);
 })());
});
