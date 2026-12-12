// Shell: cache per version. Task data: kept until a newer version replaces it. index.bin: network first.
const V = "fd4e0f07c8-3550c985";
const SHELL = ["./", "index.html", "app.js", "manifest.webmanifest", "salt.json", "icon-180.png", "icon-192.png", "icon-512.png"];
// 21.11: "reload" skips the browser's HTTP cache (GitHub Pages keeps files 10 minutes), so a new version never stores old files
self.addEventListener("install", (e) => { e.waitUntil(caches.open("shell-" + V).then((c) => c.addAll(SHELL.map((u) => new Request(u, { cache: "reload" })))).then(() => self.skipWaiting())); });
self.addEventListener("activate", (e) => {
  e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k.startsWith("shell-") && k !== "shell-" + V).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener("fetch", (e) => {
  const u = new URL(e.request.url);
  if (e.request.method !== "GET" || u.origin !== location.origin) return;
  // 12.12: the sealed writing list too; it has a fixed name, and cache-first kept a phone on its first copy for ever
  if (u.pathname.endsWith("/data/index.bin") || u.pathname.endsWith("/data/index-nivis.bin")) {
    e.respondWith(fetch(e.request, { cache: "no-store" }).then((r) => { if (r.ok) { const c = r.clone(); caches.open("defter-data").then((d) => d.put(e.request, c)); } return r; })
      .catch(() => caches.open("defter-data").then((d) => d.match(e.request)).then((r) => r || Response.error())));
    return;
  }
  if (u.pathname.includes("/data/")) {
    e.respondWith(caches.open("defter-data").then((d) => d.match(e.request).then((hit) => hit || fetch(e.request).then((r) => { if (r.ok) d.put(e.request, r.clone()); return r; }))));
    return;
  }
  e.respondWith(caches.match(e.request, { ignoreSearch: true }).then((hit) => hit || fetch(e.request).catch(() => (e.request.mode === "navigate" ? caches.match("index.html") : Response.error()))));
});
// 21.11 gentle reminders; 02.12 (ISTEK 16): the Mac sends an encrypted payload {k:"nu"|"kem", t, n, id} when there is a
// reason; an empty push (encryption failed) falls back to the general words. Silent, one at a time, a tap opens the task.
const MSG = [
  ["Karekî biçûk li benda te ye.", "Seni bekleyen küçük bir iş var."],
  ["Çend deqe guhdarî modela me fêrî kurmancî dike.", "Birkaç dakikalık dinleme modelimize Kurmancî öğretiyor."],
  ["Baxçeyê te li benda kulîlkeke nû ye. 🌷", "Bahçen yeni bir çiçek bekliyor."],
  ["Spas ji bo keda te! Dema te hebe, em li vir in.", "Emeğin için teşekkürler! Vaktin olursa buradayız."],
];
self.addEventListener("push", (e) => {
  let d = null; try { d = e.data ? e.data.json() : null; } catch (x) { d = null; }
  const m = MSG[Math.floor(Date.now() / 86400000) % MSG.length];
  let body = m[0] + "\n" + m[1], url = "./";
  if (d && d.k === "nu" && d.t) body = `Testek nû hat: ${d.t}\nYeni test geldi: ${d.t}`;
  else if (d && d.k === "kem" && d.t) body = `Hema hema qediya: ${d.t}, ${d.n} mane\nNeredeyse bitti: ${d.t}, ${d.n} kaldı`;
  if (d && d.id) url = "./#t=" + encodeURIComponent(d.id);
  e.waitUntil(self.registration.showNotification("Deng Defter",
    { body, icon: "icon-192.png", badge: "icon-192.png", tag: "deng-defter", silent: true, data: { url } }));
});
self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  e.waitUntil(self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((ws) => {
    const url = (e.notification.data && e.notification.data.url) || "./";
    for (const w of ws) if ("focus" in w) { if (url !== "./" && "navigate" in w) w.navigate(url).catch(() => {}); return w.focus(); }
    return self.clients.openWindow(url);
  }));
});
