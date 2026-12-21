/* ChatGEB: service worker exclusivo do aplicativo, sem cache de conversas. */
self.addEventListener('install', event => event.waitUntil(self.skipWaiting()));
self.addEventListener('activate', event => event.waitUntil(self.clients.claim()));
self.addEventListener('push', event => {
  event.waitUntil((async () => {
    const windows = await self.clients.matchAll({type:'window', includeUncontrolled:true});
    const active = windows.find(client => client.visibilityState === 'visible' && new URL(client.url).origin === self.location.origin && new URL(client.url).pathname.startsWith(new URL(self.registration.scope).pathname));
    if (active) {
      active.postMessage({type:'chatgeb:new-message'});
      return;
    }
    return self.registration.showNotification('ChatGEB — Nova mensagem', {
      body: 'Você recebeu uma nova mensagem. Abra o ChatGEB para visualizar.',
      tag:'chatgeb-new-message',
      renotify:true,
      icon:'./icon-geb.svg',
      badge:'./icon-geb.svg',
      data:{url:new URL('./',self.registration.scope).href}
    });
  })());
});
self.addEventListener('notificationclick', event => {
  event.notification.close();
  event.waitUntil((async () => {
    const address = new URL('./', self.registration.scope).href;
    const tabs = await self.clients.matchAll({type:'window', includeUncontrolled:true});
    const existing = tabs.find(tab => tab.url.startsWith(address));
    if (existing) { await existing.focus(); existing.postMessage({type:'chatgeb:open'}); }
    else await self.clients.openWindow(address);
  })());
});
