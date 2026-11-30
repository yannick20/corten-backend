// Service Worker — réception des Web Push Corten.
// Affiche la notification et gère le clic (focus/fenêtre).

self.addEventListener("push", (event) => {
  let data = { title: "Corten", body: "Nouvelle notification" };
  try {
    data = event.data.json();
  } catch (_) { /* payload non-JSON : défaut */ }

  event.waitUntil(
    self.registration.showNotification(data.title, {
      body: data.body,
      icon: "/icon.png", // optionnel
      badge: "/icon.png",
      data: { url: data.url || "/index.html" },
    })
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  event.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((clients) => {
      const url = event.notification.data?.url || "/index.html";
      const existing = clients.find((c) => c.url.includes(url.split("?")[0]));
      if (existing) return existing.focus();
      return self.clients.openWindow(url);
    })
  );
});
