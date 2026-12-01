// Service Worker — réception des Web Push Corten.
// Affiche la notification et gère le clic (focus/fenêtre).
//
// Pour diagnostiquer un push qui n'apparaît pas : chrome://serviceworker-internals
// → "Inspect" sur ce Service Worker, puis regarder la console.

self.addEventListener("push", (event) => {
  const fallback = { title: "Corten", body: "Nouvelle notification" };
  let data = { ...fallback };

  if (event.data) {
    // Plusieurs lectures possibles ; on essaye JSON puis texte brut.
    for (const read of [
      () => event.data.json(),
      () => JSON.parse(event.data.text()),
    ]) {
      try {
        const parsed = read();
        if (parsed && typeof parsed === "object") {
          data = { ...fallback, ...parsed };
          break;
        }
      } catch (_) {
        // essai suivant
      }
    }
  }

  console.log("[corten-sw] push reçu", {
    aDesDonnees: !!event.data,
    titre: data.title,
    corps: data.body,
  });

  event.waitUntil(
    self.registration
      .showNotification(data.title, {
        body: data.body,
        icon: "/icon.png",
        badge: "/icon.png",
        data: { url: data.url || "/index.html" },
      })
      .catch((err) => {
        // Ne jamais laisser échouer silencieusement : sans notification,
        // l'utilisateur ne voit rien et le push est considéré comme perdu.
        console.error("[corten-sw] showNotification a échoué", err);
        // Nouvel essai sans icône (une icône manquante peut faire échouer
        // l'affichage sur certains navigateurs).
        return self.registration.showNotification(data.title, {
          body: data.body,
          data: { url: data.url || "/index.html" },
        });
      })
  );
});

self.addEventListener("pushsubscriptionchange", (event) => {
  // L'abonnement a été révoqué ou a expiré : prévenir la page pour
  // qu'elle se réabonne (le serveur purgera l'ancien endpoint).
  console.warn("[corten-sw] abonnement push modifié ou expiré", event);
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
