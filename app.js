"use strict";
// Deng Defter: volunteer task pages that keep working without internet.
// Task pages arrive encrypted (AES-GCM, key from the shared password); they run in an iframe with a small
// window.claude shim whose db calls land here, in IndexedDB. Every write also goes to an outbox that is
// sent when the network is back (or shared by hand as a file).
const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };

// ---------- IndexedDB ----------
let dbp = null;
function idb() {
  if (dbp) return dbp;
  dbp = new Promise((res, rej) => {
    const r = indexedDB.open("deng-defter", 1);
    r.onupgradeneeded = () => { const d = r.result; d.createObjectStore("kv"); d.createObjectStore("docs"); d.createObjectStore("out", { keyPath: "id" }); };
    r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
  });
  return dbp;
}
async function tx(store, mode, fn) {
  const d = await idb();
  return new Promise((res, rej) => {
    const t = d.transaction(store, mode), s = t.objectStore(store); let out;
    Promise.resolve(fn(s)).then((v) => { out = v; });
    t.oncomplete = () => res(out); t.onerror = () => rej(t.error); t.onabort = () => rej(t.error);
  });
}
const req = (r) => new Promise((res, rej) => { r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
const kvGet = (k) => tx("kv", "readonly", (s) => req(s.get(k)));
const kvSet = (k, v) => tx("kv", "readwrite", (s) => { s.put(v, k); });

// ---------- crypto ----------
let key = null, teamKey = null, index = null, uid = null, name = "";
async function derive(pw) {
  const s = await (await fetch("salt.json")).json();
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(pw.trim()), "PBKDF2", false, ["deriveKey"]);
  const salt = Uint8Array.from(atob(s.salt), (c) => c.charCodeAt(0));
  return crypto.subtle.deriveKey({ name: "PBKDF2", salt, iterations: s.iter, hash: "SHA-256" }, base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
}
async function openFile(url, k) {
  const r = await fetch(url);
  if (!r.ok) throw new Error("fetch " + r.status);
  const buf = new Uint8Array(await r.arrayBuffer());
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: buf.slice(0, 12) }, k || key, buf.slice(12));
  const text = await new Response(new Blob([plain]).stream().pipeThrough(new DecompressionStream("gzip"))).text();
  return text;
}

const OPEN_PW = "deng"; // same as .parola; shown on the lock card
// ---------- boot ----------
(async () => {
  if ("serviceWorker" in navigator) {
    // 21.11: a new version used to show only on the second opening; when a new worker takes over an already
    // controlled page, reload once, but never while a task is open or a name is being typed
    const hadController = !!navigator.serviceWorker.controller;
    navigator.serviceWorker.addEventListener("controllerchange", () => {
      if (!hadController || window.__dlxReloaded) return;
      window.__dlxReloaded = true;
      if ($("frame").hidden && $("who").hidden && $("claim").hidden) location.reload(); else window.__dlxReloadOnBack = true;
    });
    try { await navigator.serviceWorker.register("sw.js"); } catch (e) {}
  }
  try { if (navigator.storage && navigator.storage.persist) navigator.storage.persist(); } catch (e) {}
  uid = await kvGet("uid");
  if (!uid) { uid = "dd_" + Array.from(crypto.getRandomValues(new Uint8Array(9)), (b) => b.toString(36).padStart(2, "0")).join("").slice(0, 14); await kvSet("uid", uid); }
  name = (await kvGet("name")) || "";
  key = await kvGet("key"); teamKey = (await kvGet("teamkey")) || null;
  // The link carries the password after "#" (never sent to the server): a tap on the link opens the app, no typing.
  // 25.11 (guhdari-4, Ek 2): "#deng.<team key>" carries the team key too; team tasks are sealed with it, not with "deng"
  let fromLink = decodeURIComponent((location.hash || "").slice(1));
  if (fromLink) { try { history.replaceState(null, "", location.pathname); } catch (e) {} }
  // 02.12 (ISTEK 16): a reminder tap opens "#t=<task id>"
  if (fromLink.startsWith("t=")) { pendingOpen = fromLink.slice(2); fromLink = ""; }
  // 29.11: "#deng!t1=<secret>,t2=<secret>" carries test keys; a locked test shows only on a device that has its key
  const bang = fromLink.indexOf("!");
  if (bang > 0) {
    for (const pair of fromLink.slice(bang + 1).split(",")) { const [lid, sec] = pair.split("="); if (lid === "yonetim" && sec) { await kvSet("adminkey", sec); continue; } if (lid && sec) { try { await kvSet("lock-" + lid, await derive(sec)); } catch (e) {} } }
    fromLink = fromLink.slice(0, bang);
  }
  const dot = fromLink.indexOf(".");
  if (dot > 0) { const tk = fromLink.slice(dot + 1); fromLink = fromLink.slice(0, dot); try { teamKey = await derive(tk); await kvSet("teamkey", teamKey); } catch (e) {} }
  if (!key && fromLink && await unlock(fromLink)) return;
  // the password is printed on the lock card anyway (volunteers are friends, Resul wants no typing): try it before asking
  if (!key && await unlock(OPEN_PW)) return;
  if (!key) { $("lock").hidden = false; return; }
  await afterUnlock();
})();

async function unlock(pw) {
  try {
    const k = await derive(pw);
    const txt = await openFile("data/index.bin", k);
    key = k; index = JSON.parse(txt);
    await kvSet("key", k); await kvSet("index", index);
    $("lock").hidden = true; $("pw").value = "";
    await afterUnlock(true);
    return true;
  } catch (err) { return false; }
}

$("lockForm").onsubmit = async (e) => {
  e.preventDefault();
  const pw = $("pw").value; $("pwBtn").disabled = true; $("pwErr").hidden = true;
  if (!(await unlock(pw))) {
    $("pwErr").textContent = navigator.onLine ? "Peyv şaş e. · Parola yanlış." : "Ji bo cara pêşî înternet lazim e. · İlk açılış için internet gerekli.";
    $("pwErr").hidden = false;
  }
  $("pwBtn").disabled = false;
};
// ---------- who: a name and a picture, nothing to write down ----------
// 21.11 (Resul): "people are forgetful, a letter-and-digit code gets forgotten, nobody saves it anywhere". The name and
// one picture from a short list are the whole key: on another phone the same name and the same picture bring the work back.
// Claude links the devices from the kimlik/<uid> records (kontrol/hub/kimlik.py); a picture is no password, just a reminder.
const SIGNS = [["sev", "🍎", "Sêv", "elma"], ["hirmi", "🍐", "Hirmî", "armut"], ["tiri", "🍇", "Tirî", "üzüm"], ["gelaz", "🍒", "Gêlaz", "kiraz"],
  ["xox", "🍑", "Xox", "şeftali"], ["zebes", "🍉", "Zebeş", "karpuz"], ["gul", "🌹", "Gul", "gül"], ["gulberojk", "🌻", "Gulberojk", "ayçiçeği"],
  ["lale", "🌷", "Lale", "lale"], ["dar", "🌳", "Dar", "ağaç"], ["ciya", "🏔️", "Çiya", "dağ"], ["sterk", "⭐", "Stêrk", "yıldız"],
  ["heyv", "🌙", "Heyv", "ay"], ["roj", "☀️", "Roj", "güneş"], ["berx", "🐑", "Berx", "kuzu"], ["hesp", "🐎", "Hesp", "at"],
  ["cuk", "🐦", "Çûk", "kuş"], ["pinpinik", "🦋", "Pinpinîk", "kelebek"], ["masi", "🐟", "Masî", "balık"], ["meshingiv", "🐝", "Mêşhingiv", "arı"],
  ["kevok", "🕊️", "Kevok", "güvercin"], ["xezal", "🦌", "Xezal", "ceylan"], ["bizin", "🐐", "Bizin", "keçi"], ["genim", "🌾", "Genim", "buğday"]];
const signOf = (key) => SIGNS.find((s) => s[0] === key);
let sign = "", pickedSign = "";
function signGrid(box, current, onPick) {
  box.textContent = "";
  for (const [key, emo, ku, tr] of SIGNS) {
    const b = el("button", "sg" + (key === current ? " on" : ""), emo);
    b.type = "button"; b.title = `${ku} · ${tr}`; b.setAttribute("aria-label", `${ku} · ${tr}`); b.setAttribute("aria-pressed", String(key === current));
    b.onclick = () => { onPick(key); signGrid(box, key, onPick); };
    box.append(b);
  }
}
const signText = (key) => { const s = signOf(key) || SIGNS[0]; return `${s[1]} ${s[2]} · ${s[3]}`; };
function showWho() {
  $("who").hidden = false;
  pickedSign = pickedSign || SIGNS[Math.floor(Math.random() * SIGNS.length)][0];
  const lbl = () => { $("signLbl").textContent = "Nîşana te · Resmin: " + signText(pickedSign); };
  signGrid($("signs"), pickedSign, (key) => { pickedSign = key; lbl(); }); lbl();
}
// names are matched as hashes (gecmis.py does the same): lower case, no accents, letters and digits only
function norm(s) { return (s || "").toLowerCase().replace(/ı/g, "i").normalize("NFD").replace(/[̀-ͯ]/g, "").replace(/[^a-z0-9]+/g, " ").trim(); }
async function h16(s) { const b = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)); return Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, "0")).join("").slice(0, 16); }
async function nameMatches(v) {
  const n = norm(v); if (!n) return [];
  const hs = [await h16(n), await h16(n.split(" ")[0])];
  return (index.people || []).filter((p) => (p.names || []).some((x) => hs.includes(x)));
}
function taskName(id) {
  const t = (index.tasks || []).find((x) => x.id === id) || (index.old || []).find((x) => x.id === id);
  return t ? t.ku : id === "gorus" ? "Nêrîn · Görüş" : id;
}
function taskSummary(p) {
  return Object.entries(p.tasks || {}).map(([id, v]) => `${taskName(id)} ${v.total && v.n >= v.total ? "✓" : v.total ? v.n + "/" + v.total : v.n}`).join(" · ");
}
$("whoForm").onsubmit = async (e) => {
  e.preventDefault();
  const v = $("nav").value.trim(); if (!v) return;
  const cands = await nameMatches(v);
  const same = cands.find((p) => p.s && p.s === pickedSign);
  if (same) return finishWho(v, same);       // same name, same picture: this is them
  if (cands.length) return askClaim(v, cands);
  finishWho(v, null);
};
function askClaim(v, cands) {
  const box = $("claim"); box.textContent = ""; box.hidden = false;
  box.append(el("h2", null, "Ev tu yî? · Bu sen misin?"),
    el("p", "tr", "Bi vî navî berê kar hatiye kirin. Heke ev tu bî, keda te ya berê tê vê telefonê. · Bu adla daha önce iş yapılmış. Sen isen önceki emeğin bu telefona gelir."));
  for (const p of cands.slice(0, 3)) {
    const c = el("div", "claimrow");
    c.append(el("p", null, `${p.s && signOf(p.s) ? signOf(p.s)[1] + " " : ""}${p.d} · ${p.p} xal`), el("p", "tr", taskSummary(p)));
    const yes = el("button", "primary", "Erê, ev ez im · Evet, benim"); yes.type = "button"; yes.onclick = () => finishWho(v, p);
    c.append(yes); box.append(c);
  }
  const no = el("button", null, "Na, ez kesekî din im · Hayır, başka biriyim"); no.type = "button"; no.onclick = () => finishWho(v, null);
  box.append(no); box.scrollIntoView({ behavior: "smooth", block: "start" });
}
let imported = 0;
async function finishWho(v, person) {
  name = v; sign = pickedSign; await kvSet("name", name); await kvSet("sign", sign);
  if (person) await kvSet("pid", person.pid);
  $("who").hidden = true; $("claim").hidden = true;
  if (person) imported = await importHistory(person);
  await saveKimlik();
  await showTasks(); download(); window.scrollTo(0, 0);
}
// 01.01.2027 (Resul: "know the volunteer from several sides: phone, name, picture"): a coarse description of the phone goes with
// the name and picture, so kimlik.py can say "same person, new installation?" to a human. No IP address, no fingerprint of
// fonts or canvas: phones on mobile networks share and change addresses, and it is not needed.
async function phoneInfo() {
  let os = "", model = "";
  try { const h = await navigator.userAgentData.getHighEntropyValues(["model", "platformVersion"]); os = `${navigator.userAgentData.platform} ${(h.platformVersion || "").split(".")[0]}`; model = h.model || ""; } catch (e) {}
  if (!os) { const u = navigator.userAgent; os = IOS() ? "iOS" : /Android/.test(u) ? "Android" : /Mac/.test(u) ? "Mac" : /Windows/.test(u) ? "Windows" : "?"; }
  return { os: os.trim(), model, ekran: [screen.width, screen.height].sort((a, b) => a - b).join("x"), ziman: navigator.language || "", app: STANDALONE() };
}
async function saveKimlik() {
  const tel = await phoneInfo(); await kvSet("telSent", 1);
  await write("kimlik", `kimlik/${uid}`, "set", { name, tel, code: myCode(), sign, link: (await kvGet("pid")) || "", hide: !!(await kvGet("hide")), at: new Date().toISOString() });
}
// the person this device belongs to: claimed by name, or linked by Claude from an earlier record
async function findMe() {
  const people = index.people || [], pid = await kvGet("pid");
  if (pid) return people.find((p) => p.pid === pid) || null;
  const hh = await h16(uid), p = people.find((x) => (x.dev || []).includes(hh));
  if (p) await kvSet("pid", p.pid);
  return p || null;
}
// the person's documents of the still-open tasks go under this device's id, so each task opens where they stopped
async function importHistory(person) {
  if (!person || !person.file || (await kvGet("hist-" + person.pid)) === person.file) return 0;
  let h; try { h = JSON.parse(await openFile(person.file)); } catch (e) { return 0; }
  const fill = (x) => (Array.isArray(x) ? x.map(fill) : x && typeof x === "object" ? Object.fromEntries(Object.entries(x).map(([a, b]) => [a, fill(b)])) : x === "{uid}" ? uid : x);
  let n = 0;
  await tx("docs", "readwrite", async (s) => {
    for (const d of h.docs) {
      const path = d.path.split("{uid}").join(uid), data = fill(d.data), kk = k(d.task, path), old = await req(s.get(kk));
      const better = path.startsWith("katki-") ? !old || (old.n || 0) < (data.n || 0) : old === undefined;
      if (better) { s.put(data, kk); n++; }
    }
  });
  await kvSet("hist-" + person.pid, person.file);
  return n;
}

async function afterUnlock(fresh) {
  if (!fresh) {
    try { index = JSON.parse(await openFile("data/index.bin")); await kvSet("index", index); }
    catch (e) {
      // a stored key that no longer opens the files (the password changed): ask again
      if (e && e.name === "OperationError") { key = null; await kvSet("key", null); if (await unlock(OPEN_PW)) return; $("lock").hidden = false; return; }
      index = await kvGet("index");
    }
  }
  if (!index) { $("lock").hidden = false; return; }
  // 02.12 (ISTEK 12–13): two language questions before anything else, also for old users (asked once)
  // 02.12 (ISTEK 17): on iPhone, adding to the home screen comes before the questions (the home-screen app starts empty)
  if (iosTab() && (await pushAskDue())) { showPushAsk(() => afterUnlock(true)); return; }
  if (!(await kvGet("unsnooze-0512"))) { await kvSet("snooze", {}); await kvSet("unsnooze-0512", 1); } // 05.12: the hide swipe is gone; hidden cards come back
  { const z = await kvGet("ziman");
    // 09.12 (Resul: "the prove-you-know-Kurdish questions keep coming, annoying"): the owner's and trusted devices are never asked
    if ((!z || !z.f || !z.y) && name) { const hh = await h16(uid); if ((index.admin || []).includes(hh) || (index.trust || []).includes(hh)) { await saveZiman("E", "E", "E", { v: 1, auto: "trusted" }); } }
    const z2 = await kvGet("ziman"); if (!z2 || !z2.f || !z2.y) { showOnboard(() => afterUnlock(true), z2); return; } }
  if (await pushAskDue()) { showPushAsk(() => afterUnlock(true)); return; }
  await applyZiman(); askNivisKey(); const adm = askAdminKey();
  if (!name) { showWho(); return; }
  sign = (await kvGet("sign")) || "";
  const me = await findMe();
  if (me) { imported = await importHistory(me); if (!sign && me.s) { sign = me.s; await kvSet("sign", sign); } }
  // a volunteer from before 21.11 has no picture yet: give one (shown on top, can be changed) and tell Claude
  if (!sign) { sign = SIGNS[Math.floor(Math.random() * SIGNS.length)][0]; await kvSet("sign", sign); await saveKimlik(); }
  else if (imported || !(await kvGet("telSent"))) await saveKimlik();
  seenToday();
  showTasks(); download();
  loadDurum().then((ch) => { if (ch && !openId) showTasks(); });
  // 12.12 (Resul: "show me every unfinished test, no passwords or links"): an admin device opens the locked tests itself
  adm.then(adminLocks).then((n) => { if (n) { if (!openId) showTasks(); download(); } }).catch(() => {});
}
// one small record a day says the app was opened, so a reminder never goes to someone who was just here
async function seenToday() {
  const day = new Date().toISOString().slice(0, 10);
  if ((await kvGet("seen")) === day) return;
  await kvSet("seen", day); await write("seen", `seen/${uid}`, "set", { day, at: new Date().toISOString() });
}

// ---------- download everything once, so it opens offline ----------
// 12.12 (Resul: "the bar stops halfway, some tasks did not download"): a finished locked test has no file (a device holding
// its key crashed here before anything downloaded); each file gets three tries; what failed is named, with a retry button;
// old versions are dropped also after a partial failure (else every new version stayed in the cache); it runs again when the
// phone is back online or the app comes back to the front; at most one short report row in 6 hours says what failed and why.
let dlBusy = false, dlFailed = 0, dlAgain = false;
async function dlOne(t) {
  let last = "";
  for (let a = 0; a < 3; a++) {
    if (a) await new Promise((r) => setTimeout(r, a * 2500));
    try {
      const r = await fetch(t.file, AbortSignal.timeout ? { signal: AbortSignal.timeout(240000) } : {});
      if (!r.ok) { last = "http " + r.status; continue; }
      await r.arrayBuffer(); return "";
    } catch (e) { last = (e && e.name) || "error"; }
  }
  return last || "error";
}
async function download() {
  if (dlBusy) { dlAgain = true; return; } // 12.12: tests unlocked while a download runs get their own pass afterwards
  if (!index || !index.tasks) return;
  dlBusy = true;
  try {
    const mine = []; for (const t of index.tasks) if (t.file && !t.old && (!t.lock || (await kvGet("lock-" + t.lock)))) mine.push(t); // 29.11: skip others' tests
    const files = mine.map((t) => t.file);
    // drop files of older versions; never while offline or while this device's sealed writing list did not load
    const nivisLoaded = !index.nivis || !(await kvGet("niviskey")) || index.tasks.some((t) => t.nk);
    if (navigator.onLine && nivisLoaded) {
      try { const c = await caches.open("defter-data"); for (const r of await c.keys()) { const p = new URL(r.url).pathname; if (p.includes("/data/") && !p.endsWith("/index.bin") && !p.endsWith("/index-nivis.bin") && !files.some((f) => p.endsWith(f))) await c.delete(r); } } catch (e) {}
    }
    let have = [];
    try { const c = await caches.open("defter-data"); have = (await c.keys()).map((r) => new URL(r.url).pathname.split("/").pop()); } catch (e) {}
    const need = files.filter((f) => !have.includes(f.split("/").pop()));
    const total = mine.reduce((a, t) => a + (t.size || 0), 0);
    if (!need.length) { dlFailed = 0; doneDl(total); return; }
    $("dl").hidden = false; $("dlT").textContent = "Kar tên daxistin… · İşler iniyor…";
    { const ob = $("dlRetry"); if (ob) ob.remove(); }
    let got = 0; const failed = [];
    for (const t of mine) {
      if (!need.includes(t.file)) { got += t.size || 0; continue; }
      $("dlS").textContent = `${t.ku} · ${(got / 1e6).toFixed(1)} / ${(total / 1e6).toFixed(1)} MB`;
      const err = await dlOne(t);
      if (err) failed.push({ id: t.id, ku: t.ku, err }); else got += t.size || 0;
      $("dlBar").style.width = (100 * got / Math.max(1, total)) + "%";
    }
    dlFailed = failed.length;
    if (failed.length) {
      $("dlT").textContent = "Hin kar nehatin daxistin · Bazı işler inmedi";
      $("dlS").textContent = "Neketin · İnmeyenler: " + failed.map((f) => f.ku).join(" · ") + ". Dema înternet hebe dîsa dest pê dike. · İnternet olunca kendisi yeniden dener.";
      const b = el("button", null, "🔁 Dîsa biceribîne · Yeniden dene"); b.type = "button"; b.id = "dlRetry";
      b.onclick = () => { b.remove(); download(); }; $("dl").append(b);
      dlReport(failed);
      return;
    }
    doneDl(total);
  } finally { dlBusy = false; if (dlAgain) { dlAgain = false; setTimeout(download, 0); } }
}
async function dlReport(failed) { // which tasks failed and why: no keys, no answers
  try {
    const last = (await kvGet("dlhata-at")) || 0; if (Date.now() - last < 6 * 3600e3) return;
    await kvSet("dlhata-at", Date.now());
    let mb = null; try { const e = await navigator.storage.estimate(); mb = { use: Math.round((e.usage || 0) / 1e6), quota: Math.round((e.quota || 0) / 1e6) }; } catch (e) {}
    const standalone = matchMedia("(display-mode: standalone)").matches || !!navigator.standalone;
    await write("dlhata", `dlhata/${uid}`, "set", { ver: index.ver, failed: failed.map((f) => ({ id: f.id, err: f.err })), mb, standalone, online: navigator.onLine, at: new Date().toISOString() });
  } catch (e) {}
}
addEventListener("online", () => { if (dlFailed && index) download(); });
document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible" && dlFailed && index && !openId) download(); });
function doneDl(total) {
  // 02.12 (ISTEK 3): told once as a short note; afterwards only in Profile -> Cihaz û dane
  kvSet("dlMB", total / 1e6);
  kvGet("firstinfo").then((f) => { if (f) { $("dl").hidden = true; return; } kvSet("firstinfo", 1); toast(`✓ Hemû kar li ser vê cîhazê ne (${(total / 1e6).toFixed(1)} MB) · Hepsi bu cihazda, artık internetsiz de açılır.`, 6000); $("dl").hidden = true; });
  installHint(); return;
  $("dl").hidden = false;
  $("dlT").textContent = "✓ Hemû kar li ser vê cîhazê ne · Hepsi bu cihazda";
  $("dlBar").style.width = "100%";
  $("dlS").textContent = `Êdî bê înternet jî vedibin (${(total / 1e6).toFixed(1)} MB). · Artık internetsiz de açılır.`;
  installHint();
}
function installHint() {
  const standalone = matchMedia("(display-mode: standalone)").matches || navigator.standalone;
  if (standalone) return;
  const ios = /iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
  $("instText").textContent = ios
    ? "Vê rûpelê di Safari de veke → Parve bike (⬆︎) → Li Ekrana Sereke Zêde Bike. · Bu sayfayı Safari'de aç → Paylaş (⬆︎) → Ana Ekrana Ekle. WhatsApp'ın içinden açtıysan önce Safari'de aç."
    : "Menûya gerokê (⋮) → Sepanê saz bike / Li ekrana sereke zêde bike. · Tarayıcı menüsü (⋮) → Uygulamayı yükle / Ana ekrana ekle. Bilgisayarda adres çubuğundaki yükle simgesi.";
  $("install").hidden = false;
}

// ---------- task cards ----------
const IMP = { 3: "Pir girîng · Çok önemli", 2: "Girîng · Önemli", 1: "Asayî · Olağan" };
// 20.11 (Resul): a few warm words now and then, asking for feedback. Kurmanji first, Turkish under it.
const NUDGES = [
  ["Her nêrîneke te modela me hinekî din fêrî kurmancî dike.", "Her görüşün modelimize biraz daha Kurmancî öğretiyor."],
  ["Tiştek ne zelal bû? Bi hevokeke kurt ji me re binivîse, em dixwînin.", "Bir şey kafana mı takıldı? Bir cümleyle yaz, okuyoruz."],
  ["Te dizanibû? Bi saya guhdariya dilxwazan me dît ku dengê me hîn pirsan wek pirs naxwîne.", "Biliyor muydun? Gönüllülerin dinlemesi sayesinde sesimizin soruları hâlâ soru gibi okumadığını gördük."],
  ["Kîjan kar xweş bû, kîjan westiyayî? Bibêje, em sererast bikin.", "Hangi iş keyifliydi, hangisi yorucu? Söyle, düzeltelim."],
  ["Spas ji bo keda te! Te dengekî ecêb bihîst? Ji me re binivîse.", "Emeğin için teşekkürler! Garip bir ses mi duydun? Bize yaz."],
  ["Fikreke te heye ku kar hêsantir bibe? Em guhdar dikin.", "İşi kolaylaştıracak bir fikrin mi var? Dinliyoruz."],
];
function feedbackCard(justFinished) {
  const [ku, tr] = NUDGES[Math.floor(Math.random() * NUDGES.length)];
  const c = el("div", "card nudge");
  const top = el("div", "row");
  top.append(el("b", null, justFinished ? "Destê te sax be! · Eline sağlık!" : "Nêrîna te · Görüşün"));
  const x = el("button", "x", "×"); x.setAttribute("aria-label", "Bigire · Kapat"); x.onclick = () => c.remove(); top.append(x);
  c.append(top, el("p", null, ku), el("p", "tr", tr));
  const open = el("button", "primary", "Nêrîna xwe binivîse · Görüşünü yaz");
  const row = el("div", "row"); row.append(open); c.append(row);
  open.onclick = () => {
    row.remove();
    const ta = el("textarea"); ta.setAttribute("aria-label", "Nêrîn · Görüş"); ta.maxLength = 2000;
    const send = el("button", "primary", "Bişîne · Gönder"); const r2 = el("div", "row"); r2.append(send);
    c.append(ta, r2); ta.focus();
    send.onclick = async () => {
      const text = ta.value.trim(); if (!text) return;
      send.disabled = true;
      // same shape as the hub's gorus/<uid> (kontrol/hub/kar/model.html): one doc per person, items appended
      const old = (await docGet("gorus", `gorus/${uid}`)) || {};
      const items = (old.items || []).concat([{ at: new Date().toISOString(), task: "defter", text }]);
      await write("gorus", `gorus/${uid}`, "set", { nav: name, items });
      c.textContent = "";
      c.append(el("b", null, "Spas! Nêrîna te gihîşt me. +5 xal"), el("p", "tr", "Teşekkürler! Görüşün kaydedildi; internet gelince bize gider. +5 puan"));
      setTimeout(() => c.remove(), 6000);
    };
  };
  return c;
}
function myCode() { return uid.slice(3, 8).toUpperCase(); }

// ---------- points, levels, the garden, the weekly race (21.11, Resul: "make it a game, with praise, a star, a flower,
// a fruit, a book"; the choices are Claude's). One point (xal) per answer, three per corrected sentence, five per note.
const W = { rastkirin: 3 };
const LEVELS = [[0, "🌱", "Şitil", "Fidan"], [30, "🌸", "Kulîlk", "Çiçek"], [100, "🍎", "Fêkî", "Meyve"], [250, "⭐", "Stêrk", "Yıldız"],
  [500, "📖", "Pirtûk", "Kitap"], [1000, "🌳", "Dar", "Ağaç"], [2000, "🏔️", "Çiya", "Dağ"], [4000, "🎙️", "Dengbêj", "Dengbêj"]];
const PRAISE = [
  ["Bi xêr hatî! Her bersiv tovek e.", "Hoş geldin! Her cevap bir tohum."],
  ["Kulîlka te vebû! Destpêkeke xweş.", "Çiçeğin açtı! Güzel bir başlangıç."],
  ["Keda te fêkî da. Spas!", "Emeğin meyve verdi. Teşekkürler!"],
  ["Tu bûyî stêrkeke projeya Deng.", "Deng projesinin bir yıldızı oldun."],
  ["Te pirtûkek nivîsand: her bersiva te rûpelek e.", "Bir kitap yazdın: her cevabın bir sayfa."],
  ["Tu bûyî darek: siya te digihîje gelek kesan.", "Bir ağaç oldun: gölgen birçok kişiye ulaşıyor."],
  ["Tu wek çiyayekî yî: kurmancî bi te bilind dibe.", "Bir dağ gibisin: Kurmancî seninle yükseliyor."],
  ["Dengbêjê Deng! Keda te di dengê modelê de dijî.", "Deng'in dengbêji! Emeğin modelin sesinde yaşıyor."],
];
const levelOf = (p) => { let i = 0; while (i + 1 < LEVELS.length && p >= LEVELS[i + 1][0]) i++; return i; };
async function countMine(task) {
  const pre = task + "|";
  const keys = await tx("docs", "readonly", (s) => req(s.getAllKeys(IDBKeyRange.bound(pre, pre + "\uffff"))));
  return keys.filter((kk) => !kk.slice(pre.length).startsWith("katki-")).length;
}
// 29.11 (Resul): "a test someone finished sinks to the bottom for everyone; nobody solves it again". The sheet script
// answers ?q=durum with each task's progress per device (hashed); a task with "many" (blind listening: at least 5
// listeners are preregistered) stays open to all. Someone else's unfinished start holds the task for 48 h.
let durum = null;
async function loadDurum() {
  if (!index || !index.endpoint || !navigator.onLine) return false;
  try {
    const r = await fetch(index.endpoint + "?q=durum", { cache: "no-store" });
    const j = await r.json();
    if (j && j.t) { const key = (d) => JSON.stringify(d ? [d.t, d.ctl, d.bitti] : null), changed = key(j) !== key(durum); durum = j; await kvSet("durum", j); return changed; }
  } catch (e) {}
  return false;
}
// 13.12 (Resul: "a test I finished on the computer still shows as not done on the phone hours later; update every
// device at short intervals"). The list asks the server again whenever the app comes to the front and every minute
// while the list is on screen (the sheet script caches its scan for 60 s), and redraws only when something changed.
const listShown = () => !openId && !$("tasks").hidden; // never draw the list over the unlock, name or task screens
async function refreshDurum() { if (document.visibilityState === "visible" && listShown() && (await loadDurum()) && listShown()) showTasks(); }
document.addEventListener("visibilitychange", () => { refreshDurum(); });
setInterval(refreshDurum, 60e3);
// the same person's devices: this one, the ones the history file links to the person, and, on an admin device, all
// admin devices (Resul's computer and phones); a test any of them finished counts as finished here too
async function myDevices(me) {
  const s = new Set([await h16(uid), ...((me && me.dev) || [])]);
  if ((index.admin || []).includes(await h16(uid))) for (const h of index.admin) s.add(h);
  return s;
}
// ---------- 02.12 (ISTEK-01ARALIK 12–14, 24–27; PLAN c): language answers, places, per-person order ----------
let ziman = null, nivisOK = false, holdTimer = null;
const v2 = () => !!(durum && durum.v === 2);
// 07.12 (Resul: a volunteer said she reads and writes Kurmanji, but could not): no more trusting a yes. One question per
// screen: does she understand; then 3 short sentences to read (pick the picture) and 3 words to hear and write. Reading
// opens nothing by itself; writing tasks open only when both are passed (n+x = "EE", the server rule is unchanged).
// Word sounds: Lingua Libre, speaker Ebulfîda, CC BY 4.0 (commons.wikimedia.org, "LL-Q36163 (kmr)-Ebulfîda-<word>.wav").
const OB_READ = [
  ["Pisîk li ser darê rûniştiye.", ["🐈 🌳", "🐈 📦", "🐕 🌳"]],
  ["Diya min nan dipêje.", ["👩 🍞", "👨‍🌾 🐄", "👧 📚"]],
  ["Baran dibare, zarok sîwanê vedikin.", ["🌧️ ☂️", "☀️ 🏖️", "❄️ ⛄"]],
  ["Kalo li hespê siwar bûye.", ["👴 🐎", "👴 🚗", "👦 🚲"]],
  ["Keçik sêvekê dixwe.", ["👧 🍎", "👧 🥛", "👦 🍎"]],
  ["Şev e û heyv li ezmên e.", ["🌙 ⭐", "☀️ 🌤️", "🌧️ ⚡"]],
];
const OB_SOUND = {"hêjîr": "data:audio/mp4;base64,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", "kûçik": "data:audio/mp4;base64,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", "mirîşk": "data:audio/mp4;base64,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", "pêwîst": "data:audio/mp4;base64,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", "rûniştin": "data:audio/mp4;base64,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", "xwarin": "data:audio/mp4;base64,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", "xwendekar": "data:audio/mp4;base64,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"};
const OB_KUR = ["ê", "î", "û", "ç", "ş", "x", "q", "w"];
function pick3(a) { const b = a.slice(); for (let i = b.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [b[i], b[j]] = [b[j], b[i]]; } return b.slice(0, 3); }
function lev(a, b) { const p = Array.from({ length: b.length + 1 }, (_, j) => j); for (let i = 1; i <= a.length; i++) { let d = p[0]; p[0] = i; for (let j = 1; j <= b.length; j++) { const t = p[j]; p[j] = Math.min(p[j] + 1, p[j - 1] + 1, d + (a[i - 1] === b[j - 1] ? 0 : 1)); d = t; } } return p[b.length]; }
function fireworks(host) {
  const cv = el("canvas"); cv.style.cssText = "position:fixed;inset:0;width:100%;height:100%;pointer-events:none;z-index:60"; host.append(cv);
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches, cx = cv.getContext("2d"), W = (cv.width = innerWidth), H = (cv.height = innerHeight), P = [];
  const col = ["#f5c542", "#e4572e", "#29a36a", "#3c8dde", "#c04bd6"];
  if (still) { for (let i = 0; i < 40; i++) { cx.fillStyle = col[i % 5]; cx.fillText("✦", Math.random() * W, Math.random() * H * 0.6); } return; }
  for (let b = 0; b < 6; b++) { const x = W * (0.15 + 0.7 * Math.random()), y = H * (0.12 + 0.3 * Math.random()), c = col[b % 5];
    for (let i = 0; i < 44; i++) { const a = Math.random() * 6.283, v = 1 + Math.random() * 3.5; P.push({ x, y, vx: Math.cos(a) * v, vy: Math.sin(a) * v, c, d: b * 14 }); } }
  const t0 = performance.now();
  (function fr(now) { const k = now - t0; cx.clearRect(0, 0, W, H);
    for (const q of P) { if (k / 16 < q.d) continue; q.x += q.vx; q.y += q.vy; q.vy += 0.05; cx.globalAlpha = Math.max(0, 1 - k / 2800); cx.fillStyle = q.c; cx.fillRect(q.x, q.y, 3, 3); }
    if (k < 2800 && document.body.contains(cv)) requestAnimationFrame(fr); else { cx.clearRect(0, 0, W, H); cv.remove(); } })(t0);
}
function showOnboard(done, old) {
  for (const id of ["lock", "who", "claim", "dl", "install", "tasks", "bar"]) if ($(id)) $(id).hidden = true;
  const box = el("section", "card ob"); box.id = "onboard"; $("lock").parentNode.insertBefore(box, $("lock"));
  const reads = pick3(OB_READ), words = pick3(Object.keys(OB_SOUND)), res = { f: null, r: [], w: [] };
  const TOTAL = 8; let step = 0, snd = null;
  const play = (w) => { try { if (snd) snd.pause(); snd = new Audio(OB_SOUND[w]); snd.play().catch(() => {}); } catch (e) {} };
  const screen = (n) => { box.textContent = ""; window.scrollTo(0, 0);
    if (n != null) { const d = el("div", "obdots"); for (let i = 0; i < TOTAL; i++) d.append(el("i", i < n ? "on" : i === n ? "now" : null)); box.append(d); } };
  const btn = (cls, a, b) => { const x = el("button", cls); x.type = "button"; x.append(el("b", null, a)); if (b) x.append(el("span", null, b)); return x; };
  function askF() {
    screen(0);
    box.append(el("p", "obku big2", "Tu Kurmancî fêm dikî?"), el("p", "obtr", "Kurmancî konuşulunca anlıyor musun?"));
    const row = el("div", "obcol");
    for (const [v, a, b] of [["E", "Erê", "Evet"], ["H", "Hinekî", "Biraz"], ["N", "Na", "Hayır"]]) {
      const x = btn("obb" + (old && old.f === v ? " on" : ""), a, b); x.onclick = () => { res.f = v; v === "N" ? finish() : intro(); }; row.append(x);
    }
    box.append(row);
  }
  function intro() {
    screen(1);
    box.append(el("p", "obku big2", "Du ceribandinên biçûk"), el("p", "obtr", "İki küçük deneme"),
      el("p", "obku", "Pêşî 3 hevokan bixwîne û wêneyê wan hilbijêre. Paşê 3 peyvan guhdarî bike û binivîse. Nêzî du deqeyan."),
      el("p", "obtr", "Önce 3 cümle oku ve resmini seç. Sonra 3 sözcük dinle ve yaz. Yaklaşık iki dakika. Not yok, sınav değil: sana uygun işleri bulmak için."));
    const go = btn("primary big", "Dest pê bike · Başla"), no = btn("obsmall", "Ez nikarim nivîsa Kurmancî bixwînim", "Kurmancî yazı okuyamıyorum");
    go.onclick = () => readQ(0); no.onclick = () => { res.r = [0, 0, 0]; finish(); };
    box.append(go, no);
  }
  function readQ(i) {
    const [s, opts] = reads[i]; screen(2 + i);
    box.append(el("p", "obtr", `Hevok ${i + 1} / 3 · Hevokê bixwîne, wêneyê wê bitikîne · Cümleyi oku, resmine dokun`), el("p", "obs", s));
    const row = el("div", "obcol");
    // no timer between screens: the first word's sound must start inside this tap (iOS)
    for (const o of pick3(opts)) { const x = btn("obe", o); x.onclick = () => { res.r[i] = o === opts[0] ? 1 : 0; i < 2 ? readQ(i + 1) : afterRead(); }; row.append(x); }
    const no = btn("obsmall", "Nizanim · Bilmiyorum"); no.onclick = () => { res.r[i] = 0; i < 2 ? readQ(i + 1) : afterRead(); };
    box.append(row, no);
  }
  function afterRead() { res.r.reduce((a, b) => a + b, 0) >= 2 ? writeQ(0) : finish(); }
  function writeQ(i) {
    const w = words[i]; screen(5 + i);
    box.append(el("p", "obtr", `Peyv ${i + 1} / 3 · Guhdarî bike û binivîse · Dinle ve yaz`));
    const hear = btn("obhear", "🔊", "Dîsa · Tekrar"); hear.onclick = () => play(w);
    const inp = el("input", "obin"); inp.setAttribute("autocomplete", "off"); inp.setAttribute("autocapitalize", "off"); inp.setAttribute("autocorrect", "off"); inp.spellcheck = false; inp.lang = "ku"; inp.setAttribute("enterkeyhint", "next");
    const keys = el("div", "obk");
    for (const c of OB_KUR) { const k = el("button", null, c); k.type = "button"; k.onclick = () => { const a = inp.selectionStart ?? inp.value.length, b = inp.selectionEnd ?? a; inp.value = inp.value.slice(0, a) + c + inp.value.slice(b); inp.focus(); try { inp.setSelectionRange(a + 1, a + 1); } catch (e) {} nx.disabled = !inp.value.trim(); }; keys.append(k); }
    const nx = btn("primary big", "Paşê · İleri"); nx.disabled = true;
    // one slip is forgiven, but never on a Kurdish letter (ê î û ç ş x w q): writing those is what is being checked
    const next = () => { const v = inp.value.trim().toLowerCase().normalize("NFC"), sp = (z) => z.replace(/[^êîûçşxwq]/g, ""); res.w[i] = { a: v, ok: lev(v, w) <= 1 && sp(v) === sp(w) ? 1 : 0 }; i < 2 ? writeQ(i + 1) : finish(); };
    inp.oninput = () => { nx.disabled = !inp.value.trim(); }; inp.onkeydown = (e) => { if (e.key === "Enter" && inp.value.trim()) { e.preventDefault(); next(); } };
    nx.onclick = next;
    const no = btn("obsmall", "Nizanim · Bilmiyorum"); no.onclick = () => { res.w[i] = { a: "", ok: 0 }; i < 2 ? writeQ(i + 1) : finish(); };
    box.append(hear, inp, keys, nx, no, el("p", "obcredit", "Deng: Ebulfîda · Lingua Libre · CC BY 4.0"));
    play(w); try { inp.focus(); } catch (e) {}
  }
  async function finish() {
    const r = res.r.reduce((a, b) => a + b, 0), wk = res.w.reduce((a, b) => a + ((b && b.ok) || 0), 0);
    const n = r >= 2 ? "E" : "N", x = n === "E" && wk >= 2 ? "E" : "N";
    await saveZiman(n, x, res.f || "N", { v: 1, r, w: wk, wa: res.w.map((z, i) => [words[i], z && z.a]) });
    screen(null);
    const both = n + x === "EE";
    box.append(el("p", "obbig", both ? "🎉" : "🎧"),
      el("p", "obku big2", both ? "Destê te sax be!" : "Spas ji bo te!"),
      el("p", "obtr big3", both ? "Eline sağlık!" : "Teşekkürler!"),
      el("p", "obku", both ? "Tu hem dixwînî hem dinivîsî. Hemû kar ji te re vekirî ne: guhdarî, nivîs û ders." : res.f === "N" ? "Karên ku Kurmancî naxwazin ji te re vekirî ne." : "Guhê te ji bo me pir bi qîmet e. Karên guhdariyê li benda te ne."),
      el("p", "obtr", both ? "Hem okuyor hem yazıyorsun. Bütün işler sana açık: dinleme, yazma ve dersler." : res.f === "N" ? "Kurmancî gerektirmeyen işler sana açık." : "Kulağın bizim için çok değerli. Dinleme işleri seni bekliyor."));
    const go = btn("primary big", "Dest pê bike · Başla"); go.onclick = () => { box.remove(); done(); }; box.append(go);
    fireworks(document.body);
  }
  askF();
}
// ISTEK 17 (PLAN (e)): ask for reminders as the 3rd setup step; "later" asks again every 3 days, at most 3 more times
const IOS = () => /iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
const STANDALONE = () => matchMedia("(display-mode: standalone)").matches || !!navigator.standalone;
const iosTab = () => IOS() && !STANDALONE();
const pushState = () => ("Notification" in window ? Notification.permission : "none");
async function pushAskDue() {
  const p = await kvGet("push");  // "on", or "off" = the volunteer turned it off in Profile: never nag
  if (p === "on" || p === "off" || pushState() === "denied") return false;
  if (!iosTab() && (!("PushManager" in window) || pushState() === "none" || !index || !index.vapid)) return false;
  const a = (await kvGet("pushAsk")) || { n: 0, at: 0 };
  return a.n === 0 || (a.n < 4 && Date.now() - a.at >= 3 * 864e5);
}
function showPushAsk(done) {
  for (const id of ["lock", "who", "claim", "dl", "install", "tasks", "bar"]) if ($(id)) $(id).hidden = true;
  const box = el("section", "card"), msg = el("p", "tr"); box.id = "pushask";
  const later = el("button", "small", "Paşê · Sonra"); later.type = "button";
  const finish = async () => { const a = (await kvGet("pushAsk")) || { n: 0, at: 0 }; await kvSet("pushAsk", { n: a.n + 1, at: Date.now() }); box.remove(); done(); };
  later.onclick = finish;
  if (iosTab()) {
    const inApp = /FBAN|FBAV|Instagram|WhatsApp|Line\/|GSA\//.test(navigator.userAgent) || !/Safari\//.test(navigator.userAgent);
    box.append(el("h2", null, "Li ekrana sereke zêde bike · Ana ekrana ekle"),
      el("p", null, "Bîranîn li iPhone'ê tenê ji ekrana sereke dixebite. Navê xwe û heman nîşanê hilbijêre: keda te tê."),
      el("p", "tr", "iPhone'da hatırlatma yalnız ana ekrandan çalışır. Orada aynı adı ve aynı resmi seç: emeğin gelir."));
    const ol = el("ol");
    if (inApp) ol.append(el("li", null, "Pêşî vê rûpelê di Safari'yê de veke (⋯ → Safari). · Önce bu sayfayı Safari'de aç (⋯ → Safari'de aç)."));
    for (const [ku, tr] of [["Safari → Parve bike ⬆︎", "Safari → Paylaş ⬆︎"], ["Li Ekrana Sereke Zêde Bike ➕", "Ana Ekrana Ekle ➕"], ["Ji ekrana sereke Deng Defter veke", "Ana ekrandaki Deng Defter'i aç"]]) ol.append(el("li", null, `${ku} · ${tr}`));
    const r0 = el("div", "row"); r0.append(later); box.append(ol, r0);
  } else {
    const yes = el("button", "primary", "🔔 Destûr bide · İzin ver"); yes.type = "button";
    // requestPermission must run inside this tap (iOS requires it); setReminder calls it first thing
    yes.onclick = async () => { yes.disabled = true; if (await setReminder(true, msg)) { box.remove(); done(); } else { yes.disabled = false; await finish(); } };
    box.append(el("h2", null, "Bîranîn · Hatırlatma"),
      el("p", null, "Dilxwazên ku nayên bîranîn, kar ji bîr dikin. Rojê herî zêde carekê dibêjin."),
      el("p", "tr", "Hatırlatılmayan gönüllü unutuyor. Günde en çok bir kez haber veririz."),
      (() => { const r = el("div", "row"); r.append(yes, later); return r; })(), msg);
  }
  $("lock").parentNode.insertBefore(box, $("lock"));
}
async function saveZiman(n, x, f, y) {
  ziman = { n, x, f, y, at: new Date().toISOString() }; await kvSet("ziman", ziman);
  await tx("out", "readwrite", (s) => { s.put({ id: "ziman-" + Date.now().toString(36), uid, name, task: "ziman", path: "ziman/" + uid, op: "set", data: { n, x, f, y }, at: ziman.at, sent: 0 }); });
  if (n + x !== "EE") await kvSet("niviskey", null);
  await askNivisKey(); queueSync();
}
// the key of the sealed nivis list comes only from the server and only for "Erê, Erê" (c4); offline: asked on the next opening
async function askNivisKey() {
  if (!ziman || ziman.n + ziman.x !== "EE" || !index || !index.endpoint || !navigator.onLine || (await kvGet("niviskey"))) return;
  try {
    const j = await (await fetch(`${index.endpoint}?q=ziman&u=${encodeURIComponent(uid)}&n=${ziman.n}&x=${ziman.x}`, { cache: "no-store", signal: AbortSignal.timeout(15000) })).json();
    if (j && j.k) await kvSet("niviskey", await derive(j.k));
  } catch (e) {}
}
// 03.12: an admin device (its hash in index.admin) gets the admin key from the server, no link needed; a wrong key from an old link is replaced
async function askAdminKey() {
  if (!index || !index.endpoint || !navigator.onLine || !(index.admin || []).includes(await h16(uid))) return;
  try {
    const j = await (await fetch(`${index.endpoint}?q=yonetimkey&u=${encodeURIComponent(uid)}`, { cache: "no-store", signal: AbortSignal.timeout(15000) })).json();
    if (j && j.k && j.k !== (await kvGet("adminkey"))) await kvSet("adminkey", j.k);
  } catch (e) {}
}
// "Na" to either question: listening only. Writing tasks leave the list, so cards, download and search never see them.
async function applyZiman() {
  ziman = ziman || (await kvGet("ziman")); nivisOK = !!ziman && ziman.n === "E" && ziman.x === "E";
  if (!nivisOK) {
    const gone = index.tasks.filter((t) => t.beceri === "nivis"); index.tasks = index.tasks.filter((t) => t.beceri !== "nivis");
    try { const c = await caches.open("defter-data"); for (const t of gone) await c.delete(t.file); } catch (e) {}
    return;
  }
  const k = index.nivis ? await kvGet("niviskey") : null;
  if (k) try {
    let nv = JSON.parse(await openFile("data/index-nivis.bin", k));
    // 12.12: the service worker kept the first copy of this list for ever, so a phone asked for deri14-1 under a file name
    // gone since 09.12 (http 404) and never saw newer writing tasks; a copy from another build is dropped and fetched again
    if (nv.ver !== index.ver && navigator.onLine) {
      try { const c = await caches.open("defter-data"); for (const r of await c.keys()) if (new URL(r.url).pathname.endsWith("/data/index-nivis.bin")) await c.delete(r); } catch (e) {}
      try { nv = JSON.parse(await openFile("data/index-nivis.bin", k)); } catch (e) {}
    }
    for (const t of nv.tasks) if (!index.tasks.some((x) => x.id === t.id)) index.tasks.push({ ...t, nk: 1 });
  } catch (e) {}
}
// at most `cap` people at once (c2 ?q=tut); offline or old server: the task opens as before
async function hold(t, resume) {
  if (!t.cap || !v2() || !index.endpoint || !navigator.onLine) return { ok: true };
  try { return await (await fetch(`${index.endpoint}?q=tut&t=${encodeURIComponent(t.id)}&u=${encodeURIComponent(uid)}${resume ? "&r=1" : ""}`, { cache: "no-store", signal: AbortSignal.timeout(10000) })).json(); }
  catch (e) { return { ok: true }; }
}
function release(id) {
  if (index && index.endpoint && v2() && navigator.onLine) fetch(`${index.endpoint}?q=birak&t=${encodeURIComponent(id)}&u=${encodeURIComponent(uid)}`, { cache: "no-store" }).catch(() => {});
}
const WHY = { dolu: "Niha du kes vî karî dikin. Karekî din hilbijêre. · Şu an iki kişi bu işi yapıyor. Başka bir iş seç.",
  kapali: "Ev kar temam bû, spas! · Bu iş tamamlandı, teşekkürler!", guven: "Ev kar niha ji te re ne vekirî ye. · Bu iş şu an sana açık değil.", nivis: "Ev kar niha ji te re ne vekirî ye. · Bu iş şu an sana açık değil." };
async function hmacHex(k, m) {
  const ck = await crypto.subtle.importKey("raw", new TextEncoder().encode(k), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return Array.from(new Uint8Array(await crypto.subtle.sign("HMAC", ck, new TextEncoder().encode(m))), (x) => x.toString(16).padStart(2, "0")).join("");
}
// 30.11 (Resul): "I want to be able to finish any test and close it for everyone". The project owner's phone sends a
// small record under the made-up id "kapat:<task>" (close) or "ac:<task>" (open again); the newer of the two wins.
// The sheet script needs no change: it already lists every id's progress per task, hashed.
async function closedState(t) {
  if (!durum || !durum.t) return false;
  const hk = await h16("kapat:" + t.id), ha = await h16("ac:" + t.id);
  let k = null, a = null;
  for (const x of durum.t[t.id] || []) { if (x.h === hk) k = x; else if (x.h === ha) a = x; }
  return !!k && (!a || k.at > a.at);
}
async function adminMark(t, close) {
  const ak = await kvGet("adminkey");
  if (v2() && ak) { // c5: a signed record from the admin's own uid; the server checks list + signature
    const at = new Date().toISOString(), path = (close ? "kapat:" : "ac:") + t.id, imza = await hmacHex(ak, path + "|" + at);
    await tx("out", "readwrite", (s) => { s.put({ id: "yonetim-" + Date.now().toString(36), uid, name, task: "yonetim", path, op: "set", data: { op: close ? "kapat" : "ac", t: t.id, imza }, at, sent: 0 }); });
    durum.ctl = durum.ctl || {}; durum.ctl.kapali = durum.ctl.kapali || {};
    if (close) durum.ctl.kapali[t.id] = at; else { delete durum.ctl.kapali[t.id]; if (durum.ctl.tene) delete durum.ctl.tene[t.id]; }
    await sync(); showTasks(); return;
  }
  const at = new Date().toISOString(), id = (close ? "kapat:" : "ac:") + t.id;
  const rec = { id: id + "-" + Date.now().toString(36), uid: id, name, task: t.id, path: (close ? "kapat/" : "ac/") + t.id, op: "set", data: { n: 1, by: "p1", at }, at, sent: 0 };
  await tx("out", "readwrite", (s) => { s.put(rec); });
  // the app shows it at once; the sheet's answer (cached up to a minute) catches up on the next opening
  const list = (durum && durum.t && durum.t[t.id]) || [];
  list.push({ h: await h16(id), n: 1, at });
  if (durum && durum.t) durum.t[t.id] = list;
  await sync(); showTasks();
}
async function takenBy(t, tot, me) {
  if (t.many || t.guide || !tot || !durum || !durum.t) return null;
  const mine = new Set([await h16(uid), ...((me && me.dev) || [])]);
  const hk = await h16("kapat:" + t.id), ha = await h16("ac:" + t.id);
  let st = null;
  for (const x of durum.t[t.id] || []) {
    if (mine.has(x.h) || x.h === hk || x.h === ha) continue;
    if (x.n >= tot) return "done";
    if (x.n > 0 && Date.now() - Date.parse(x.at) < 48 * 3600e3) st = "busy";
  }
  return st;
}
async function score(me) {
  let pts = 0; const done = new Set(), prog = {};
  for (const t of index.tasks) {
    if (t.guide) continue;
    const kd = await docGet(t.id, `katki-${t.id}/${uid}`);
    let n = (kd && kd.n) || 0, tot = (kd && kd.total) || 0;
    // 29.11: lesson pages (ders-*) write no katki doc, so they never showed as finished: count the device's own item docs
    if (!tot && t.items) { tot = t.items; n = Math.min(tot, await countMine(t.id)); }
    prog[t.id] = { n, tot }; pts += n * (W[t.id] || 1); if (tot && n >= tot) done.add(t.id);
  }
  // old tests count from the published record (they are no longer in the app)
  if (me) for (const [id, v] of Object.entries(me.tasks || {})) {
    if (id === "gorus" || index.tasks.some((t) => t.id === id)) continue;
    pts += (W[id] || 1) * v.n; if (v.total && v.n >= v.total) done.add(id);
  }
  const g = await docGet("gorus", `gorus/${uid}`);
  const mine = ((g && g.items) || []).filter((i) => (i.text || "").trim().split(/\s+/).length >= 3).length;
  const notes = Math.min(10, Math.max(mine, (me && me.tasks && me.tasks.gorus && me.tasks.gorus.n) || 0));
  pts += 5 * notes;
  let guides = 0; for (const t of index.tasks) if (t.guide && (await kvGet("read-" + t.id))) guides++;
  return { pts, done, prog, notes, guides, week: me ? (me.w || 0) + Math.max(0, pts - (me.p || 0)) : pts };
}
function garden(sc) {
  const fl = "🌷".repeat(sc.done.size), fr = "🍎".repeat(Math.min(20, Math.floor(sc.pts / 100))), bk = "📖".repeat(sc.guides);
  return (fl + fr + bk) || "";
}
async function meCard(me, sc) {
  const lv = levelOf(sc.pts), L = LEVELS[lv], nx = LEVELS[lv + 1], s = signOf(sign) || SIGNS[0];
  const c = el("div", "card me");
  const head = el("div", "mehead");
  const who = el("div", "who"); who.append(el("b", null, name), el("span", "lv", `${L[1]} ${L[2]} · ${L[3]}`), el("span", "pts", `${sc.pts} xal · puan`));
  head.append(el("span", "bigsign", s[1]), who); c.append(head);
  if (nx) {
    const bar = el("div", "prog"), i = el("i"); i.style.width = Math.max(3, 100 * (sc.pts - L[0]) / (nx[0] - L[0])) + "%"; bar.append(i);
    c.append(bar, el("p", "tr", `Hê ${nx[0] - sc.pts} xal heta ${nx[1]} ${nx[2]} · ${nx[3]} olmana ${nx[0] - sc.pts} puan`));
  }
  const gd = garden(sc);
  if (gd) { const g = el("p", "garden", gd); g.title = "🌷 test qediya · 🍎 her 100 xal · 📖 rêber xwendî"; c.append(el("p", "tr", "Baxçeyê te · Bahçen: 🌷 biten test · 🍎 her 100 puan · 📖 okunan rehber"), g); }
  c.append(el("p", "tr", `Nîşana te ${s[1]} ${s[2]} e. Li telefoneke din navê xwe binivîse û vê nîşanê hilbijêre: keda te tê. · Resmin ${s[1]} (${s[3]}). Başka telefonda adını yaz, bu resmi seç: emeğin gelir.`));
  const row = el("div", "row small"), grid = el("div", "signs"), msg = el("p", "tr");
  grid.hidden = true;
  const ch = el("button", null, "Nîşanê biguhere · Resmi değiştir"); ch.type = "button";
  ch.onclick = () => { grid.hidden = !grid.hidden; if (!grid.hidden) signGrid(grid, sign, async (key) => { sign = key; await kvSet("sign", sign); await saveKimlik(); showTasks(); }); };
  const hidden = !!(await kvGet("hide"));
  const hd = el("button", null, hidden ? "Navê min nîşan bide · Adımı göster" : "Navê min veşêre · Adımı gizle"); hd.type = "button";
  hd.title = "Di rêza pêşbirkê de · Yarış sıralamasında";
  hd.onclick = async () => { await kvSet("hide", !hidden); await saveKimlik(); showTasks(); };
  const on = (await kvGet("push")) === "on";
  const rm = el("button", on ? null : "primary", on ? "🔕 Bîranînê bigire · Hatırlatmayı kapat" : "🔔 Carinan bîne bîra min · Ara sıra hatırlat"); rm.type = "button";
  rm.onclick = async () => { rm.disabled = true; if (await setReminder(!on, msg)) showTasks(); else rm.disabled = false; };
  row.append(ch, hd, rm); c.append(row, grid,
    el("p", "tr", "Bîranîn: rojê herî zêde carekê, tenê dema karekî nû hebe an karê te hindik mabe; bi roj, bê deng. · Hatırlatma: günde en çok bir kez, yalnız yeni iş gelince ya da işinin azı kalınca; gündüz, sessiz."), msg);
  if (!on) c.append(el("p", "warn", pushState() === "denied"
    ? "🔕 Bîranîn girtî ye: destûr hat redkirin. iPhone: Mîheng → Agahdarî → Deng Defter. Android: mîhengên gerokê → Agahdarî. · 🔕 Hatırlatma kapalı: izin reddedildi. iPhone: Ayarlar → Bildirimler → Deng Defter. Android: tarayıcı ayarları → Bildirimler."
    : iosTab() ? "🔕 Bîranîn girtî ye. Pêşî li ekrana sereke zêde bike. · 🔕 Hatırlatma kapalı. Önce ana ekrana ekle (Paylaş ⬆︎ → Ana Ekrana Ekle)."
    : "🔕 Bîranîn girtî ye. · 🔕 Hatırlatma kapalı."));
  return c;
}
function boardRows(me, sc) {
  const rows = (index.people || []).filter((p) => p.p > 0).map((p) => ({ ...p }));
  const live = { pid: me ? me.pid : "self", d: name, s: sign, p: sc.pts, w: sc.week, self: true };
  const at = rows.findIndex((p) => me && p.pid === me.pid);
  if (at >= 0) rows[at] = { ...rows[at], ...live }; else if (sc.pts > 0) rows.push(live);
  return rows;
}
// ISTEK 21: own place in one line (weekly, else all time)
function myRank(me, sc) {
  const rows = boardRows(me, sc);
  for (const by of ["w", "p"]) { const xs = rows.filter((p) => p[by] > 0).sort((a, b) => b[by] - a[by]); const i = xs.findIndex((p) => p.self); if (i >= 0) return { i: i + 1, n: xs.length, by }; }
  return null;
}
// ISTEK 19: how many people use the app, from the server's durum v2 "say" (names never leave the server)
function peopleLine() {
  const s = v2() && durum.say; if (!s || !(s.hefte_acan || s.hefte_yapan)) return null;
  return el("p", "small", `👥 Vê hefteyê ${s.hefte_acan || 0} kes hatin, ${s.hefte_yapan || 0} kes kar kirin${s.bugun_yapan ? `, îro ${s.bugun_yapan}` : ""}. · Bu hafta ${s.hefte_acan || 0} kişi uygulamayı açtı, ${s.hefte_yapan || 0} kişi iş yaptı${s.bugun_yapan ? `, bugün ${s.bugun_yapan}` : ""}.`);
}
function boardCard(me, sc) {
  const rows = boardRows(me, sc);
  const total = rows.reduce((a, p) => a + p.p, 0);
  const c = el("div", "card board");
  c.append(el("h2", null, "Pêşbirka dilxwazan · Gönüllü yarışı"));
  { const r = myRank(me, sc); if (r) c.append(el("p", "small", `Tu ${r.i}. yî (ji ${r.n} kesan, ${r.by === "w" ? "vê hefteyê" : "hemû dem"}) · Sıran: ${r.i}. (${r.n} kişi içinde, ${r.by === "w" ? "bu hafta" : "tüm zamanlar"})`)); const pl = peopleLine(); if (pl) c.append(pl); }
  const tabs = el("div", "row small"), list = el("ol", "rank");
  const draw = (by) => {
    list.textContent = "";
    const xs = rows.filter((p) => p[by] > 0).sort((a, b) => b[by] - a[by]);
    const mine = xs.findIndex((p) => p.self);
    xs.forEach((p, i) => {
      if (i >= 5 && i !== mine) return;
      const li = el("li", p.self ? "self" : null);
      li.append(el("span", "rk", ["🥇", "🥈", "🥉"][i] || `${i + 1}.`), el("span", "nm", `${p.s && signOf(p.s) ? signOf(p.s)[1] + " " : ""}${p.self ? name + " (tu · sen)" : p.d}`), el("span", "xp", `${p[by]} xal`));
      list.append(li);
    });
    if (!xs.length) list.append(el("li", "tr", "Vê hefteyê hîn kes tune. Yê pêşî tu be! · Bu hafta henüz kimse yok. İlk sen ol!"));
    for (const b of tabs.children) b.setAttribute("aria-pressed", String(b.dataset.by === by));
  };
  for (const [by, t] of [["w", "Vê hefteyê · Bu hafta"], ["p", "Hemû dem · Tüm zamanlar"]]) {
    const b = el("button", null, t); b.type = "button"; b.dataset.by = by; b.onclick = () => draw(by); tabs.append(b);
  }
  c.append(tabs, list); draw("w");
  const goal = index.goal || { xal: 5000, until: "2026-12-31" };
  const bar = el("div", "prog"), i = el("i"); i.style.width = Math.min(100, 100 * total / goal.xal) + "%"; bar.append(i);
  c.append(el("p", null, `Armanca hevpar: ${goal.xal.toLocaleString("tr")} xal heta ${goal.until.slice(8, 10)}.${goal.until.slice(5, 7)} · niha ${total.toLocaleString("tr")}`),
    bar, el("p", "tr", `Ortak hedef: ${goal.until.slice(8, 10)}.${goal.until.slice(5, 7)}'e kadar hep birlikte ${goal.xal.toLocaleString("tr")} puan. Sıralama ara ara güncellenir${index.boardAt ? " (son: " + index.boardAt.slice(8, 10) + "." + index.boardAt.slice(5, 7) + " " + index.boardAt.slice(11, 16) + ")" : ""}; senin puanın anında değişir.`));
  return c;
}
async function celebrateCard(sc) {
  const lv = levelOf(sc.pts), last = await kvGet("lv");
  await kvSet("lv", lv);
  if (!imported && (last === undefined || last === null || lv <= last)) return null;
  const L = LEVELS[lv], c = el("div", "card cheer");
  c.append(el("p", "cheerbig", L[1]));
  if (imported) c.append(el("b", null, "Keda te ya berê gihîşt vê telefonê! · Önceki emeğin bu telefona geldi!"));
  c.append(el("b", null, `${L[2]} · ${L[3]}`), el("p", null, PRAISE[lv][0]), el("p", "tr", PRAISE[lv][1]));
  imported = 0;
  return c;
}
function oldCard(me, sc) {
  // 05.12: tests closed after Resul finished them (still in index.tasks with "old"), newest first, then the older list
  const old = [...index.tasks.filter((t) => t.old).map((t) => ({ id: t.id, ku: t.ku, tr: t.tr || "", when: t.old })), ...(index.old || [])];
  if (!old.length) return null;
  const c = el("div", "oldbox");
  const b = el("button", null, `📜 Testên kevn · Eski testler (${old.length})`); b.type = "button";
  const ul = el("ul", "old"); ul.hidden = true;
  for (const o of old) {
    const p = sc && sc.prog[o.id], v = p && p.n ? { n: p.n, total: p.tot } : me && me.tasks && me.tasks[o.id];
    const li = el("li"); li.append(el("span", null, `${o.ku} · ${o.tr}`), el("span", "tr", ` ${o.when}`));
    if (v) li.append(el("span", "okc", v.total && v.n >= v.total ? " ✓" : ` ${v.n}${v.total ? "/" + v.total : ""}`));
    ul.append(li);
  }
  b.onclick = () => { ul.hidden = !ul.hidden; };
  c.append(b, ul,);
  return c;
}
// ---------- 02.12 (ISTEK 1–7): top bar with avatar and send state, five tabs, Profile; the bottom #bar is gone ----------
const TABS = [["mal", "🏠", "Mal"], ["guhdari", "🎧", "Guhdarî"], ["nivis", "✍️", "Nivîs û Ders"], ["peshbirk", "🏆", "Pêşbirk"], ["deng", "🔊", "Deng"]];
let tab = null, lastY = 0;
function toast(msg, ms = 5000) { const t = el("div", "toast", msg); t.setAttribute("role", "status"); document.body.append(t); setTimeout(() => t.remove(), ms); }
// 30.12 (Resul): share the app from inside it; the link carries the open password, so the receiver types nothing
async function shareApp() {
  const url = location.origin + location.pathname + "#deng";
  if (navigator.share) { try { await navigator.share({ title: "Deng Defter", url }); return; } catch (e) { if (e.name === "AbortError") return; } }
  try { await navigator.clipboard.writeText(url); toast("✓ Girêdan hat kopîkirin · Bağlantı kopyalandı"); } catch (e) { toast(url, 15000); }
}
function ensureChrome() {
  if ($("topbar")) return;
  const tb = el("div"); tb.id = "topbar";
  const av = el("button"); av.id = "avatar"; av.type = "button"; av.setAttribute("aria-label", "Profîl · Profil"); av.onclick = () => setTab("profil");
  const dot = el("span", null, "●"); dot.id = "syncdot"; dot.onclick = () => setTab("profil");
  const sb = el("button", null, "🔍"); sb.type = "button"; sb.id = "searchBtn"; sb.setAttribute("aria-label", "Lê bigere · Ara"); sb.onclick = openSearch;
  const gb = el("button", null, "💬"); gb.type = "button"; gb.id = "gorusBtn"; gb.setAttribute("aria-label", "Nêrîn · Görüş"); gb.onclick = () => openGorus();
  const sh = el("button", null, "📤"); sh.type = "button"; sh.id = "shareBtn"; sh.setAttribute("aria-label", "Parve bike · Paylaş"); sh.onclick = shareApp;
  tb.append(av, el("b", null, "Deng Defter"), sh, sb, gb, dot);
  $("tasks").parentNode.insertBefore(tb, $("tasks").parentNode.firstChild);
  const oldHead = document.querySelector(".wrap > header"); if (oldHead) oldHead.hidden = true;
  const bar = el("nav"); bar.id = "tabbar"; bar.setAttribute("role", "tablist");
  for (const [id, ic, lb] of TABS) { const b = el("button"); b.type = "button"; b.dataset.tab = id; b.setAttribute("role", "tab"); b.append(el("span", null, ic), lb); b.onclick = () => setTab(id); bar.append(b); }
  document.body.append(bar);
  // ISTEK 6: hide the tab bar while scrolling down, back when scrolling up or at the top/bottom; never with the keyboard open
  addEventListener("scroll", () => {
    const y = scrollY, bottom = innerHeight + y >= document.documentElement.scrollHeight - 4, dy = y - lastY;
    if (Math.abs(dy) > 12) { bar.classList.toggle("off", dy > 0 && y > 64 && !bottom); lastY = y; }
    if (y < 64 || bottom) bar.classList.remove("off");
  }, { passive: true });
  addEventListener("focusin", (e) => { if (/INPUT|TEXTAREA/.test(e.target.tagName)) bar.classList.add("off"); });
  addEventListener("focusout", () => bar.classList.remove("off"));
}
// ISTEK 8: search in task names, descriptions and page headings (index heads); only tasks this device can see
let visibleIds = new Set();
function overlay(id) { const ov = el("div"); ov.id = id; ov.style.cssText = "position:fixed;inset:0;z-index:30;background:var(--bg);overflow:auto;padding:calc(10px + env(safe-area-inset-top,0px)) 16px 24px"; document.body.append(ov); return ov; }
async function openSearch() {
  const ov = overlay("search"), row = el("div", "row"), inp = el("input"), x = el("button", null, "✕"), res = el("div");
  inp.type = "search"; inp.placeholder = "Lê bigere · Ara"; inp.style.flex = "1"; x.type = "button"; x.setAttribute("aria-label", "Bigire · Kapat"); x.onclick = () => ov.remove();
  row.append(inp, x); ov.append(row, res); inp.focus();
  const recent = (await kvGet("search")) || [];
  const showRecent = () => { res.textContent = ""; for (const r of recent) { const b = el("button", null, "🕘 " + r); b.type = "button"; b.onclick = () => { inp.value = r; run(); }; res.append(b); } };
  const LBL = { guhdari: "🎧 Guhdarî", nivis: "✍️ Nivîs û Ders", genel: "🔊 Deng" };
  const run = () => {
    const q = norm(inp.value); res.textContent = ""; if (q.length < 2) { showRecent(); return; }
    const groups = {};
    for (const t of index.tasks) {
      if (!visibleIds.has(t.id)) continue;
      const hay = norm([t.ku, t.tr, t.kd, t.td].join(" ")), hits = (t.heads || []).filter((h) => norm(h).includes(q));
      if (hay.includes(q) || hits.length) (groups[t.beceri || "guhdari"] = groups[t.beceri || "guhdari"] || []).push({ t, hits });
    }
    if (!Object.keys(groups).length) { res.append(el("p", "tr", "Tiştek nehat dîtin · Bir şey bulunamadı")); return; }
    for (const [g, list] of Object.entries(groups)) {
      res.append(el("p", "sep", LBL[g] || g));
      for (const { t, hits } of list) {
        const b = el("button", null, t.ku + (hits.length ? " — " + hits.slice(0, 3).join(" · ") : "")); b.type = "button"; b.style.textAlign = "left";
        b.onclick = async () => { const v = inp.value.trim(); await kvSet("search", [v, ...recent.filter((r) => r !== v)].slice(0, 5)); ov.remove(); openTask(t); };
        res.append(b);
      }
    }
  };
  inp.oninput = run; showRecent();
}
// ISTEK 11: feedback from the top bar (and from a task frame); same gorus/<uid> document, items get kind and task
async function openGorus(task) {
  const ov = overlay("gorusSheet"), kinds = [["test", "Test/Ders"], ["fikir", "Fikir"], ["hata", "Çewtî · Hata"], ["din", "Din · Diğer"]];
  let kind = task ? "test" : "fikir";
  const row = el("div", "row"), ta = el("textarea"), send = el("button", "primary", "Bişîne · Gönder"), x = el("button", null, "✕");
  ta.rows = 5; ta.style.width = "100%"; ta.placeholder = "Binivîse · Yaz"; send.type = x.type = "button"; x.onclick = () => ov.remove();
  for (const [k, l] of kinds) { const b = el("button", k === kind ? "primary" : null, l); b.type = "button"; b.onclick = () => { kind = k; for (const c of row.children) c.classList.toggle("primary", c === b); }; row.append(b); }
  ov.append(el("h2", null, "Nêrîn · Görüş"), row, ta, el("div", "row"), x);
  ov.lastChild.previousSibling.append(send, x);
  { const a = whatsappLink(); if (a) ov.append(a); }
  send.onclick = async () => {
    const text = ta.value.trim(); if (!text) return; send.disabled = true;
    const old = (await docGet("gorus", `gorus/${uid}`)) || {};
    const items = (old.items || []).concat([{ at: new Date().toISOString(), task: task || "defter", kind, text }]);
    await write("gorus", `gorus/${uid}`, "set", { nav: name, items });
    ov.remove(); toast("Spas! · Teşekkürler!", 3000);
  };
  ta.focus();
}
async function setTab(id) { tab = id; await kvSet("tab", id); scrollTo(0, 0); showTasks(); }
async function paintChrome(sc) {
  ensureChrome();
  const av = $("avatar"), photo = await kvGet("photo"), lv = LEVELS[levelOf(sc.pts)];
  av.textContent = photo ? "" : (signOf(sign) || SIGNS[0])[1]; av.style.backgroundImage = photo ? `url(${photo})` : ""; av.title = lv[2] + " · " + lv[3];
  for (const b of $("tabbar").children) { b.hidden = b.dataset.tab === "nivis" && !nivisOK; b.setAttribute("aria-selected", String(b.dataset.tab === tab)); }
  $("tabbar").hidden = false; $("topbar").hidden = false;
}
async function profileView(box, me, sc) {
  box.append(el("h2", null, "Profîl · Profil"));
  box.append(await meCard(me, sc));
  { const a = whatsappLink(); if (a) box.append(a); }
  { const sz = await snoozedCard(); if (sz) box.append(sz); }
  { const rt = el("button", null, "🔁 Ceribandina xwendin û nivîsînê dîsa · Okuma-yazma denemesini yeniden yap"); rt.type = "button";
    rt.onclick = async () => { const z = (await kvGet("ziman")) || {}; await kvSet("ziman", { ...z, y: null }); location.reload(); }; box.append(rt); }
  if (await isAdminDev()) { const ab = el("button", null, "🛠 Rêveberî · Yönetim"); ab.type = "button"; ab.id = "adminBtn"; ab.onclick = adminView; box.append(ab); }
  { const lb = el("button", null, "🔑 Girêdana testê bi cih bike · Test bağlantısını yapıştır"); lb.type = "button"; lb.id = "linkBtn"; lb.onclick = pasteLink; box.append(lb); }
  // photo stays on this device only (never in a record)
  const pc = el("div", "card"), inp = el("input"); inp.type = "file"; inp.accept = "image/*"; inp.id = "photoIn";
  inp.onchange = () => { const f = inp.files[0]; if (!f) return; const r = new FileReader(); r.onload = async () => { const img = new Image(); img.onload = async () => { const c = document.createElement("canvas"), z = 160, m = Math.min(img.width, img.height); c.width = c.height = z; c.getContext("2d").drawImage(img, (img.width - m) / 2, (img.height - m) / 2, m, m, 0, 0, z, z); await kvSet("photo", c.toDataURL("image/jpeg", 0.8)); showTasks(); }; img.src = r.result; }; r.readAsDataURL(f); };
  const rm = el("button", null, "Wêneyê rake · Fotoğrafı kaldır"); rm.type = "button"; rm.onclick = async () => { await kvSet("photo", null); showTasks(); };
  pc.append(el("b", null, "Wêne · Fotoğraf"), el("p", "tr", "Tenê li ser vê cîhazê dimîne. · Yalnız bu cihazda kalır, kimseye gitmez."), inp, rm); box.append(pc);
  const dc = el("div", "card"), mb = (await kvGet("dlMB")) || 0;
  dc.append(el("b", null, "Cîhaz û dane · Cihaz ve veri"), el("p", "tr", `✓ ${mb.toFixed(1)} MB li ser vê cîhazê ye. · Bu cihazda; internetsiz de açılır.`), el("p", "tr", "Ji bo naskirina te nav, nîşan û cureyê telefonê tên tomarkirin. · Seni tanımak için adın, resmin ve telefonunun türü kaydedilir."));
  const inner = $("bar").querySelector(".in"); if (inner) dc.append(inner); // send now + WhatsApp, with their handlers
  box.append(dc);
}
// ISTEK 15: one info card a day (kv.bilgiDay), in turn without repeats (kv.bilgiI); a closed card goes to the archive in Deng
const today = () => new Date(Date.now() - new Date().getTimezoneOffset() * 6e4).toISOString().slice(0, 10);
async function bilgiCard() {
  const L = (index && index.bilgi) || []; if (!L.length) return null;
  const d = today(); let cur = await kvGet("bilgiDay");
  if (!cur || cur.day !== d) {
    const i = ((await kvGet("bilgiI")) || 0) % L.length; cur = { day: d, id: L[i].id, closed: false };
    await kvSet("bilgiI", i + 1); await kvSet("bilgiDay", cur);
    const seen = (await kvGet("bilgiSeen")) || []; if (!seen.includes(cur.id)) { seen.push(cur.id); await kvSet("bilgiSeen", seen); }
  }
  const c = L.find((x) => x.id === cur.id); if (!c || cur.closed) return null;
  const ico = { spas: "💚", agahi: "💡", pesniyar: "👉", kar: "📈" }[c.tur] || "💡";
  const box = el("div", "card bilgi"); box.dataset.bilgi = c.id;
  const x = el("button", "small", "✕"); x.type = "button"; x.setAttribute("aria-label", "Bigire · Kapat"); x.style.float = "right";
  x.onclick = async () => { cur.closed = true; await kvSet("bilgiDay", cur); box.remove(); };
  box.append(x, el("p", null, ico + " " + c.ku), el("p", "tr", c.tr));
  return box;
}
async function bilgiArchive() {
  const L = (index && index.bilgi) || [], seen = (await kvGet("bilgiSeen")) || [];
  const got = L.filter((c) => seen.includes(c.id)); if (!got.length) return null;
  const det = el("details", "card"); det.id = "bilgi-arsiv";
  det.append(el("summary", null, `💡 Kartên agahiyê · Bilgi kartları (${got.length})`));
  for (const c of got.slice().reverse()) det.append(el("p", null, c.ku), el("p", "tr", c.tr));
  return det;
}
async function showTasks(justFinished) {
  $("tasks").hidden = false; $("bar").hidden = true;
  if (!tab) tab = (await kvGet("tab")) || "mal";
  if (tab === "nivis" && !nivisOK) tab = "mal";
  const box = $("cards"); box.textContent = "";
  const me = await findMe(), sc = await score(me);
  await paintChrome(sc);
  if (pendingOpen) { const t = (index.tasks || []).find((x) => x.id === pendingOpen); pendingOpen = null; if (t && !t.old) setTimeout(() => openTask(t), 0); }
  if (tab === "profil") { await profileView(box, me, sc); refreshSync(); return; }
  if (tab === "peshbirk") { box.append(boardCard(me, sc)); refreshSync(); return; }
  if (tab === "mal") { const cheer = await celebrateCard(sc); if (cheer) box.append(cheer); }
  // 01.01.2027 (Resul: "show confused volunteers a simple message, make their work easy"): three people passed the opening
  // questions and answered nothing; the first card was a 134-minute task under four blocks of text. Now one card with one
  // button comes first (startCard); for a newcomer (under 60 points) everything else waits behind "other work".
  const helper = !(index.admin || []).includes(await h16(uid)), plain = helper && sc.pts < 60;
  if ($("tasks").nextElementSibling !== $("install")) $("tasks").after($("install"));
  $("install").style.display = plain && !sc.pts ? "none" : "";
  if (tab === "mal" && !plain) { const b = await bilgiCard(); if (b) box.append(b); }
  if (tab === "deng") { const a = await bilgiArchive(); if (a) box.append(a); }
  // 20.11 (Resul): most important first; 21.11: finished tests sink to the bottom, faded, old tests under one button
  // 02.12 (c5): admin = this device's hash in index.admin AND the admin key from Resul's own link; the name decides nothing
  const myh = await h16(uid), admin = (index.admin || []).includes(myh) && !!(await kvGet("adminkey"));
  const rows = [], pins = (await kvGet("pin")) || [], snz = (await kvGet("snooze")) || {};
  if (!durum) durum = await kvGet("durum");
  const mine = await myDevices(me);
  for (const [i, t] of index.tasks.entries()) {
    if (t.old) continue; // 05.12: finished tests live in the old list
    if ((snz[t.id] || 0) > Date.now()) continue; // ISTEK 9: "not now" hides a task for 7 days
    if (t.lock && !(await kvGet("lock-" + t.lock))) continue; // a locked test: only on a device that has its key
    let { n = 0, tot = 0 } = sc.prog[t.id] || {};
    if (!t.guide && durum && durum.t) { // progress made on the person's other devices
      const all = tot || t.items || 0;
      for (const x of durum.t[t.id] || []) if (mine.has(x.h) && x.n > n) { n = Math.min(x.n, all || x.n); tot = all; }
    }
    // 30.11 (Resul): "open the very critical work only to people with a good trust score" (index.trust: hashed
    // device ids that passed the attention checks; ekip/deng-defter/guven.py). The owner's devices always see it.
    if (t.trust && !admin && !(index.trust || []).includes(await h16(uid))) continue;
    const done = !t.guide && tot > 0 && n >= tot;
    t._n = n;
    let closed, taken, full = false;
    if (v2()) { // 02.12 (ISTEK 23–26): server-side closing, "only selected", auto close after `kapan` finishers, places
      const c = durum.ctl || {}, kp = (c.kapan || {})[t.id] ?? t.kapan ?? 0;
      closed = !t.guide && !!(c.hemu || (c.kapali || {})[t.id] || ((c.tene || {})[t.id] && !c.tene[t.id].includes(myh)) || (!n && kp && ((durum.bitti || {})[t.id] || 0) >= kp));
      taken = closed ? "closed" : null;
      full = !n && !!t.cap && ((durum.tut || {})[t.id] || 0) >= t.cap;
    } else {
      closed = !t.guide && (await closedState(t));
      taken = closed ? "closed" : !done && !n ? await takenBy(t, tot || t.items || 0, me) : null;
    }
    rows.push({ t, i, n, tot, done, taken, admin, full, pin: pins.includes(t.id), ord: await h16(uid + ":" + t.id), lv: Number(t.imp) || 1 });
  }
  // 02.12 (ISTEK 25): pinned, then half-done, then importance; inside a band a fixed per-person order; full tasks last in their band
  const open = rows.filter((r) => !r.done && !r.taken).sort((a, b) => (b.pin - a.pin) || ((b.n > 0) - (a.n > 0)) || (b.lv - a.lv) || (a.full - b.full) || (a.ord < b.ord ? -1 : a.ord > b.ord ? 1 : 0)), fin = rows.filter((r) => r.done || r.taken);
  // a warm note: right after a finished task, otherwise on about one opening in three
  const finished = justFinished && rows.some((r) => r.t.id === justFinished && r.done);
  visibleIds = new Set(rows.map((r) => r.t.id));
  let seen = await kvGet("seenTasks");
  if (!seen) { seen = [...visibleIds]; await kvSet("seenTasks", seen); }
  const fresh = rows.filter((r) => !seen.includes(r.t.id) && !r.done && !r.taken);
  const inTab = (r) => tab === "mal" || (r.t.beceri || "guhdari") === (tab === "deng" ? "genel" : tab);
  if (tab === "mal") {
    if (helper) box.append(await startCard(open, justFinished, sc));
    if (helper) { const w = await wishCard(sc, open); if (w) box.append(w); const a = whatsappLink(); if (a) box.append(a); }
    if (plain) {
      const rest = open.filter((r) => !r.t.team || teamKey);
      if (rest.length) {
        const more = el("button", null, (rest.every((r) => r.t.guide || !r.t.items) ? "Ji bo xwendin û guhdarîkirinê · Okumak ve dinlemek için" : "Karên din · Diğer işler") + ` (${rest.length})`); more.type = "button";
        more.onclick = () => { more.remove(); for (const r of rest) box.append(taskCard(r)); };
        box.append(more);
      }
      refreshSync(); return;
    }
    if (finished) box.append(feedbackCard(finished)); // ISTEK 11: the random 35% card is gone
    // ISTEK 7: unsent answers older than a day and no network -> one line
    const outs = await outAll(), old = outs.filter((r) => !r.sent && Date.now() - Date.parse(r.at) > 864e5);
    if (old.length && !navigator.onLine) { const c = el("div", "card hint"); const b = el("button", null, "Hin bersiv neçûn · Bazı cevaplar gitmedi → WhatsApp ile gönder"); b.type = "button"; b.onclick = () => $("share").click(); c.append(b); box.append(c); }
    if (fresh.length) { // ISTEK 18
      const c = el("div", "card hint"), o = el("button", "primary", "Veke · Aç"); o.type = "button";
      o.onclick = async () => { await kvSet("seenTasks", [...seen, ...fresh.map((r) => r.t.id)]); openTask(fresh[0].t); };
      c.append(el("b", null, "🆕 Testek nû hat · Yeni test geldi: " + fresh[0].t.ku + (fresh.length > 1 ? ` (+${fresh.length - 1})` : "")), o); box.append(c);
    }
    { const pl = peopleLine(); if (pl) box.append(pl); }
    const mr = myRank(me, sc), rk = el("button", null, mr ? `🏆 Tu ${mr.i}. yî · Sıran: ${mr.i}. / ${mr.n} →` : "🏆 Rêza te · Sıran →"); rk.type = "button"; rk.onclick = () => setTab("peshbirk"); box.append(rk);
    for (const r of open.slice(0, 6)) box.append(taskCard(r));
  } else {
    for (const r of open.filter(inTab)) box.append(taskCard(r));
    const f2 = fin.filter(inTab);
    if (f2.length) { box.append(el("p", "sep", "Yên qediyayî · Bitenler")); for (const r of f2) box.append(taskCard(r)); }
    if (tab === "guhdari") { const oc = oldCard(me, sc); if (oc) box.append(oc); }
  }
  refreshSync();
}
// 01.01.2027 (Resul: "ask the volunteers what kind of tests they want; we will prepare everyone's favourites"). Asked once,
// by tapping: after the first answers, or right away when there is no work for this person. Kept in gorus/<uid> as kind "daxwaz".
const WISHES = [["guhdari", "🎧 Guhdarî bikim û hilbijêrim", "Dinleyip seçmek"], ["nishan", "✗ Peyvên şaş nîşan bikim", "Yanlış sözcükleri işaretlemek"],
  ["rastkirin", "✎ Nivîsê rast bikim", "Yazıyı düzeltmek"], ["xwendin", "🎙 Bixwînim an biaxivim", "Okumak ya da konuşmak"],
  ["cirok", "📖 Çîrok û stran", "Masal ve şarkı"], ["kurt", "⏱ Karên pir kurt", "Çok kısa işler"]];
async function wishCard(sc, open) {
  if (await kvGet("wish")) return null;
  if (sc.pts < 5 && open.some((r) => !r.t.guide && (r.tot || r.t.items) && !r.t.team)) return null;
  const c = el("div", "card"), picked = new Set(); c.id = "wishcard";
  c.append(el("b", null, "Tu karên çawa dixwazî?"), el("p", "tr", "Nasıl testler istersin? Birden çok seçebilirsin."));
  const send = el("button", "primary", "Bişîne · Gönder"); send.type = "button"; send.disabled = true;
  for (const [k, ku, tr] of WISHES) {
    const b = el("button", null); b.type = "button"; b.append(document.createTextNode(ku + " · " + tr)); b.setAttribute("aria-pressed", "false");
    b.onclick = () => { picked.has(k) ? picked.delete(k) : picked.add(k); const on = picked.has(k); b.classList.toggle("primary", on); b.setAttribute("aria-pressed", String(on)); send.disabled = !picked.size && !ta.value.trim(); };
    c.append(b);
  }
  const ta = el("input"); ta.type = "text"; ta.maxLength = 300; ta.placeholder = "Fikra te (ne mecbûrî) · Kendi fikrin"; ta.setAttribute("aria-label", ta.placeholder);
  ta.oninput = () => { send.disabled = !picked.size && !ta.value.trim(); };
  send.onclick = async () => {
    send.disabled = true;
    const old = (await docGet("gorus", `gorus/${uid}`)) || {}, wish = [...picked];
    const items = (old.items || []).concat([{ at: new Date().toISOString(), task: "defter", kind: "daxwaz", wish, text: ta.value.trim() }]);
    await write("gorus", `gorus/${uid}`, "set", { nav: name, items }); await kvSet("wish", wish.length ? wish : ["fikir"]);
    c.remove(); toast("Spas! Em ê karên wisa amade bikin. · Teşekkürler! Böyle testler hazırlayacağız.", 5000);
  };
  const no = el("button", "obsmall", "Ne niha · Şimdi değil"); no.type = "button"; no.onclick = async () => { await kvSet("wish", "na"); c.remove(); };
  const row = el("div", "row"); row.append(send, no); c.append(ta, row);
  return c;
}
// the one thing to do now: a half-done task, else for a newcomer the easiest one ("start" in tasks.json, then the shortest),
// else the first of the list. A task that was opened and left without an answer is not offered again while there is another.
function whatsappLink() { // 01.01.2027 (Resul): "people who want to reach me can do it on WhatsApp"
  const u = index && index.iletisim && index.iletisim.whatsapp; if (!u || !/^https:\/\/chat\.whatsapp\.com\//.test(u)) return null;
  const a = el("a", "wa", "💬 Pirsek heye? Di koma WhatsAppê de ji Resul re binivîse · Sorun mu var? WhatsApp grubunda Resul'e yaz"); a.href = u; a.target = "_blank"; a.rel = "noopener";
  return a;
}
async function startCard(open, justLeft, sc) {
  const left = (await kvGet("left")) || {}, can = open.filter((r) => !r.t.guide && (r.tot || r.t.items) && !r.full && (!r.t.team || teamKey));
  const back = justLeft && can.find((r) => r.t.id === justLeft && !r.n);
  if (back) { left[justLeft] = Date.now(); await kvSet("left", left); }
  const easy = can.slice().sort((a, b) => (!!b.t.start - !!a.t.start) || ((a.t.min || 999) - (b.t.min || 999)));
  const fresh = (l) => l.find((r) => !left[r.t.id]);
  const r = can.find((x) => x.n > 0) || (back || sc.pts < 60 ? fresh(easy) || easy[0] : fresh(can) || can[0]);
  const c = el("div", "card cheer"); c.id = "startcard";
  const say = (ku, tr) => c.append(el("p", "obku", ku), el("p", "tr", tr));
  if (!r) {
    say("Spas! Niha ji bo te karekî nû tune.", "Teşekkürler! Şu an sana uygun yeni bir iş yok.");
    say("Dema karek hebe, li vir xuya dibe.", "Yeni iş gelince burada görünür.");
    return c;
  }
  const { t, n, tot } = r, writes = t.beceri === "nivis";
  if (n) say(`Destê te sax be! Te ${n} ji ${tot} qedandin.`, `Eline sağlık! ${tot} parçadan ${n} tanesini bitirdin.`);
  else if (back) say("Zor bû? Ne xem e. Vê biceribîne.", "Zor mu geldi? Dert değil. Bunu dene.");
  else say("Bi xêr hatî! Tenê li bişkoka jêr bixe.", "Hoş geldin! Yalnız aşağıdaki düğmeye bas.");
  if (!n) writes ? say("Guhdarî bike. Li peyva şaş bitikîne.", "Dinle. Yanlış sözcüğe dokun.")
    : say("Guhdarî bike û bersivê hilbijêre.", "Dinle ve cevabı seç.");
  const go = el("button", "primary big", n ? "▶ Bidomîne · Devam et" : "▶ Dest pê bike · Başla"); go.type = "button"; go.onclick = () => openTask(t);
  c.append(go);
  const long = (t.min || 0) > 30;
  c.append(el("p", "tr", n && tot - n <= 10 ? "Hindik ma! Kengî bixwazî raweste. · Az kaldı! İstediğin an bırak, hepsi kaydolur." : n || long ? "10 perçe bes in. Kengî bixwazî raweste. · 10 parça yeter. İstediğin an bırak, hepsi kaydolur."
    : `Nêzî ${t.min || 10} deqe. Kengî bixwazî raweste. · Yaklaşık ${t.min || 10} dk. İstediğin an bırak, hepsi kaydolur.`));
  return c;
}
function taskCard(r) { const c = taskCardRaw(r); if (c && c.dataset) c.dataset.tid = r.t.id; return c; }
// 25.12 (Resul): every waiting test shows the day it was prepared, the target day and the latest day (Türkiye time, last day included)
const trDate = (s) => s.split("-").reverse().join(".");
function daysLeft(s) { const today = new Date(Date.now() + 108e5).toISOString().slice(0, 10); return Math.round((Date.parse(s) - Date.parse(today)) / 864e5); }
function whenBox(t) {
  if (!t.added && !t.latest) return null;
  const w = el("div", "when"), line = (cls, s) => w.append(el("span", cls, s));
  if (t.added) line(null, `📝 Hat amadekirin · Hazırlandı: ${trDate(t.added)}`);
  if (t.due) line(null, `🎯 Armanc · Hedef: ${trDate(t.due)}`);
  if (t.latest) {
    const n = daysLeft(t.latest);
    line(n < 0 ? "late" : n <= 3 ? "soon" : null, `⏰ Herî dereng · En geç: ${trDate(t.latest)} (${n < 0 ? "dem derbas bû · süresi geçti" : n === 0 ? "îro · bugün" : `${n} roj man · ${n} gün kaldı`})`);
  }
  if (t.dueWhy) line("why", t.dueWhy);
  return w;
}
function taskCardRaw({ t, n, tot, done, lv, taken, admin }) {
  if (taken) {
    const c = el("div", "card imp" + lv + " done");
    const chip = el("span", "chip imp" + lv);
    chip.append(el("i", "dot"), document.createTextNode(taken === "closed" ? "🔒 Hate girtin · Kapatıldı" : taken === "done" ? "✓ Yekî din qedand · Başka biri bitirdi" : "⏳ Yekî din li ser dixebite · Başka biri çözüyor"));
    c.append(chip, el("h2", null, t.ku), el("p", "tr", t.tr));
    c.append(el("p", "tr", taken === "closed" ? "Spas! Ev kar hate girtin, êdî ne hewce ye. · Teşekkürler, bu iş kapatıldı, artık gerekmiyor." : taken === "done" ? "Spas! Ev kar êdî ne hewce ye. · Teşekkürler, bu iş artık gerekmiyor." : "Heke di 2 rojan de neqede, ji nû ve vedibe. · 2 gün içinde bitmezse yeniden açılır."));
    if (admin) {
      const row = el("div", "row"), go = el("button", null, "Kontrol bike · Kontrol et"); go.onclick = () => openTask(t); row.append(go);
      if (taken === "closed") { const re = el("button", null, "Ji nû ve veke · Yeniden aç"); re.onclick = () => adminMark(t, false); row.append(re); }
      c.append(row);
    }
    return c;
  }
  const c = el("div", "card imp" + lv + (done ? " done" : ""));
  const chip = el("span", "chip imp" + lv); chip.append(el("i", "dot"), document.createTextNode(done ? "✓ Qediya · Bitti" : IMP[lv]));
  c.append(chip, el("h2", null, t.ku), el("p", "tr", t.tr));
  if (!done && t.kd) c.append(el("p", null, t.kd));
  if (!done && t.td) c.append(el("p", "tr", t.td));
  const meta = el("div", "meta");
  if (t.min && !done) meta.append(el("span", null, `⏱ ~${t.min} deqe · dk`));
  if (n) meta.append(el("span", "pill" + (done ? " ok" : ""), `${n}${tot ? " / " + tot : ""}`));
  if (!t.guide && !done && tot) meta.append(el("span", null, `+${(tot - n) * (W[t.id] || 1)} xal`));
  c.append(meta);
  if (!done && !t.guide) { const w = whenBox(t); if (w) c.append(w); }
  // 03.12 (ISTEK 10): a started task shows how far along it is
  if (n && tot && !done && !t.guide) { const bar = el("div", "prog"), i = el("i"); i.style.width = Math.max(3, Math.min(100, 100 * n / tot)) + "%"; bar.append(i); c.append(bar); }
  const row = el("div", "row");
  const go = el("button", done ? null : "primary", t.guide ? "Bixwîne · Oku" : done ? "Dîsa veke · Yeniden aç" : n ? `Bidomîne · Devam et${tot ? ` · %${Math.min(99, Math.floor(100 * n / tot))}` : ""}` : "Dest pê bike · Başla");
  go.onclick = () => openTask(t); row.append(go);
  // 03.12 (ISTEK 9): the visible twin of the swipe gestures
  if (!done && !t.guide) {
    const more = el("button", "small", "⋯"); more.type = "button"; more.setAttribute("aria-label", "Zêdetir · Diğer");
    more.onclick = (e) => {
      e.stopPropagation(); const old = c.querySelector(".moremenu"); if (old) { old.remove(); return; }
      const m = el("div", "row moremenu");
      const a1 = el("button", "small", "⭐ Ji bo paşê · Sonraya ayır"); a1.type = "button"; a1.onclick = () => swipeCard(t.id, 1);
      const a2 = el("button", "small", "🙈 Niha na · Şimdi değil"); a2.type = "button"; a2.onclick = () => swipeCard(t.id, -1);
      m.append(a1, a2); c.append(m);
    };
    row.append(more);
  }
  // 30.11: the project owner closes any task for everyone (asks once, can be opened again from "Bitenler")
  if (admin && !t.guide) {
    const cl = el("button", null, "Ji bo herkesî bigire · Herkese kapat");
    cl.onclick = () => { if (confirm("Bu iş herkes için kapansın mı? Bitenler bölümünden yeniden açabilirsin.")) adminMark(t, true); };
    row.append(cl);
  }
  if (t.trust) meta.append(el("span", null, "🛡 tenê yên pêbawer · yalnız güvenilenler"));
  // 05.12: on the owner's device a group task shows its link, to share by hand with trusted people
  if (admin && t.team && index.teamAdmin) {
    const cp = el("button", null, "🔗 Girêdanê kopî bike · Bağlantıyı kopyala");
    cp.onclick = () => copyTeamLink(cp);
    row.append(cp);
  }
  c.append(row);
  return c;
}

// ---------- gentle reminders (push, opt-in): the Mac sends at most one every four days, by day, silent ----------
function b64u(s) { s = s.replace(/-/g, "+").replace(/_/g, "/"); const b = atob(s + "===".slice((s.length + 3) % 4)); return Uint8Array.from(b, (x) => x.charCodeAt(0)); }
async function setReminder(on, msg) {
  try {
    if (!on) {
      try { const reg = await navigator.serviceWorker.ready, sub = await reg.pushManager.getSubscription(); if (sub) await sub.unsubscribe(); } catch (e) {}
      await write("push", `push/${uid}`, "set", { on: false, at: new Date().toISOString() });
      await kvSet("push", "off"); return true;
    }
    const ios = /iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
    const standalone = matchMedia("(display-mode: standalone)").matches || navigator.standalone;
    if (!("serviceWorker" in navigator) || !("PushManager" in window) || !("Notification" in window)) {
      msg.textContent = ios && !standalone
        ? "Pêşî sepanê li ekrana sereke zêde bike (Safari → Parve bike ⬆︎ → Li Ekrana Sereke Zêde Bike), paşê ji wir veke û dîsa biceribîne. · Önce uygulamayı ana ekrana ekle, oradan açıp yeniden dene."
        : "Ev gerok agahdariyan nade. · Bu tarayıcı bildirim göstermiyor.";
      return false;
    }
    if (!index.vapid) { msg.textContent = "Bîranîn hîn ne amade ye. · Hatırlatma henüz hazır değil."; return false; }
    if ((await Notification.requestPermission()) !== "granted") { msg.textContent = "Destûr nehat dayîn. · İzin verilmedi; istersen tarayıcı ayarlarından açabilirsin."; return false; }
    const reg = await navigator.serviceWorker.ready;
    const sub = (await reg.pushManager.getSubscription()) || (await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: b64u(index.vapid) }));
    await write("push", `push/${uid}`, "set", { on: true, sub: sub.toJSON(), tz: (Intl.DateTimeFormat().resolvedOptions().timeZone || ""), at: new Date().toISOString() });
    await kvSet("push", "on"); return true;
  } catch (e) { msg.textContent = "Nebû · Olmadı: " + String((e && e.message) || e); return false; }
}

let openId = null, pendingOpen = null;
// 12.12 (Resul tapped the old written "Rastkirina Axaftinê" and nothing happened): an old test says so and offers its successor
const OLD_NEXT = { rastkirin: "rastkirin-tik-1" };
// 12.12 (Resul: "which tests need punctuation, capitals, proper names? write it at the top of every test"; and what "clean" is)
const RULE_MERC = "<b>Nivîs:</b> tenê peyv tên jimartin. Peyva şaş: carekê bitikîne (rastkirin ne mecbûr e). Peyva kêm: li navbera du peyvan bitikîne. Tîpên mezin û biçûk û xalbendî nayên jimartin; ji ber wan peyvê nîşan neke. Heke kurtenav wek ku tê xwendin hatibe nivîsîn ('peyede'), wê wek şaş nîşan neke. <b>Deng:</b> <b>Paqij</b>: tenê axaftvan, zelal; dengê paşxaneyê tune ye an jî ewqas sivik e ku tenê bi baldarî tê bihîstin û tu peyvê nagire. <b>Navîn</b>: dengê paşxaneyê yekser tê bihîstin (muzîk, qelebalix, ba, olan) lê hemû peyv zelal in. <b>Xirab</b>: tiştek peyvan digire, axaftina li paş tê fêmkirin, du kes bi hev re diaxivin, muzîk serdest e, deng dixişxişe an qut dibe."
  + "<br><span style='opacity:.8'><b>Yazı:</b> yalnız sözcükler sayılır. Yanlış sözcüğe bir kez dokun (düzeltmek zorunlu değil). Eksik sözcük: iki sözcüğün arasına dokun. Büyük-küçük harf ve noktalama sayılmaz; bunlar yüzünden sözcük işaretleme. Kısaltma okunuşuyla yazılmışsa ('peyede') yanlış sayma. <b>Ses:</b> <b>Temiz</b>: tek konuşmacı, net; arka ses yok ya da ancak dikkat edince duyuluyor ve hiçbir sözcüğü örtmüyor. <b>Orta</b>: arka ses hemen fark ediliyor (müzik, kalabalık, rüzgâr, yankı) ama her sözcük net. <b>Kötü</b>: bir şey sözcükleri örtüyor, arkadaki konuşma anlaşılıyor, iki kişi üst üste konuşuyor, müzik baskın, ses cızırtılı ya da kesik.</span>";
const RULE_GUH = "<b>Ji bo guh:</b> peyv û tîpên bi şapik (ê/e, î/i, û/u) û ç/c, ş/s girîng in. Tîpên mezin û biçûk nayên jimartin; tenê kurtenavan bi tîpên mezin binivîse: PYD (ne 'peyede'). Xalbendî ne hewce ye; tenê heke hevok bi dengê xwe eşkere pirs be, '?' deyne (ne mecbûr e)."
  + "<br><span style='opacity:.8'><b>Kulak için:</b> sözcükler ve şapkalı harfler (ê/e, î/i, û/u) ile ç/c, ş/s önemli. Büyük-küçük harf sayılmaz; yalnız kısaltmaları büyük harfle yaz: PYD ('peyede' değil). Noktalama gerekmez; yalnız cümle sesinden açıkça soruysa '?' koy (zorunlu değil).</span>";
const RULE_LISTEN = "Di vê testê de nivîs tune: tenê guhdarî bike û bersivê hilbijêre. <span style='opacity:.8'>· Bu testte yazı yok: yalnız dinle ve seç.</span>";
function ruleFor(t) {
  if (/^merc1-/.test(t.id)) return RULE_MERC;
  if (/^(rastkirin|deri14|ders-)/.test(t.id)) return RULE_GUH;
  if (t.beceri === "guhdari") return RULE_LISTEN;
  return "";
}
function withRule(html, t) {
  let r = ruleFor(t); if (!r || !html) return html;
  // the older writing pages still ask for every punctuation mark (04.12); this note replaces that line (12.12)
  if (r === RULE_GUH && /Xalbendî girîng e/.test(html)) r += "<br><b>Ev not li şûna rêza \"Xalbendî girîng e\" ya li jêr e. · Bu not, aşağıdaki \"Xalbendî girîng e\" satırının yerine geçer.</b>";
  // 01.01.2027: on the writing pages the first sound was five screens down. The three steps stay in sight; the rules and the
  // page's own guide are folded, one tap away
  if (/^(deri14|ders-)/.test(t.id)) {
    const fix = t.id.startsWith("deri14") ? ["Li peyva şaş bitikîne.", "Yanlış sözcüğe dokun."] : ["Li peyva şaş bitikîne.", "Yanlış sözcüğe dokun."];
    r = `<b>1.</b> Guhdarî bike. <b>2.</b> ${fix[0]} <b>3.</b> Li <b>Tomar bike</b> bixe.<br><span style="opacity:.8"><b>1.</b> Dinle. <b>2.</b> ${fix[1]} <b>3.</b> <b>Tomar bike</b> düğmesine bas.</span>`
      + `<br>Tîpên ê, î, û, ç, ş girîng in. <span style="opacity:.8">· Bu harfler önemli.</span><br>Rastkirin zor e? <b>✗ Tenê nîşan bike</b> hilbijêre. <span style="opacity:.8">· Düzeltmek zor mu? <b>Yalnız işaretle</b>'yi seç.</span>`
      + `<details style="margin-top:6px"><summary style="cursor:pointer;min-height:32px">Hemû rêzik · Bütün kurallar</summary>${r}</details>`;
    html = html.replace('<details class="guide" id="guide" open>', '<details class="guide" id="guide">');
  }
  const box = `<div class="dlx-rule" style="margin:8px 12px 4px;padding:8px 10px;border:1px solid rgba(127,127,127,.4);border-radius:10px;font:14px/1.45 system-ui,-apple-system,sans-serif">${r}</div>`;
  const b = /<body[^>]*>/i.exec(html);
  return b ? html.slice(0, b.index + b[0].length) + box + html.slice(b.index + b[0].length) : box + html;
}
async function openTask(t) {
  if (t.old) { // 05.12: a finished test has no page any more
    const nx = OLD_NEXT[t.id] && index.tasks.find((x) => x.id === OLD_NEXT[t.id] && !x.old);
    if (nx) { if (confirm(`Ev test qediya; ya nû "${nx.ku}" e. Veke?\nBu test bitti; yenisi "${nx.ku}". Açayım mı?`)) openTask(nx); }
    else toast("Ev test qediya; rûpela wê êdî tune. · Bu test bitti, sayfası artık yok.", 5000);
    return;
  }
  const hr = await hold(t, (t._n || 0) > 0);
  if (hr && hr.ok === false) { alert(WHY[hr.why] || WHY.dolu); return; }
  clearInterval(holdTimer); if (t.cap && v2()) holdTimer = setInterval(() => hold(t, true), 10 * 60e3);
  { const hd = document.querySelector("#frame header"); if (hd) hd.hidden = false; hdrY = 0; } $("ftitle").textContent = t.ku; $("fst").textContent = ""; $("frame").hidden = false; if ($("tabbar")) $("tabbar").hidden = true;
  if (t.guide) kvSet("read-" + t.id, 1);
  let html;
  try {
    const lk = t.lock ? await kvGet("lock-" + t.lock) : null;
    if (t.lock && !lk) throw new Error("lock");
    // 05.12 (Resul could not see the readers' part): a home-screen app never gets the "#deng.<team key>" link (iPhone keeps it
    // apart from Safari), so the group link can be pasted here once; the key is kept on this device after that
    if (t.team && !teamKey) await askTeamLink(t);
    if (t.team && !teamKey) throw new Error("team");
    html = await openFile(t.file, lk || (t.team ? teamKey : t.nk ? await kvGet("niviskey") : null));
    html = withRule(html, t);
  }
  catch (e) { html = t.team ? "<p style='font:16px system-ui;padding:16px'>🔒 Ev kar tenê bi girêdana nû ya koma WhatsAppê vedibe: girêdanê ji komê veke. · Bu iş yalnız WhatsApp grubundaki yeni bağlantıyla açılır: bağlantıyı gruptan aç.</p>" : "<p style='font:16px system-ui;padding:16px'>Kar nehat vekirin. Dema înternet hebe dîsa biceribîne. · İş açılamadı; internet varken yeniden dene.</p>"; }
  openId = t.id; closeSubs();
  const pos = (await kvGet("pos-" + t.id)) || {};
  // 01.01.2027: places saved while the long guide was open point thousands of pixels too far down now: start at the top once
  if (/^(deri14|ders-)/.test(t.id) && !(await kvGet("fold-" + t.id))) { pos.y = 0; await kvSet("fold-" + t.id, 1); }
  const boot = `<script>window.DLX_TASK=${JSON.stringify(t.id)};window.DLX_POS=${Number(pos.y) || 0};${SHIM}<\/script><script>${LISTEN}<\/script><script>${POS}<\/script>`;
  const m = /^\s*<!doctype[^>]*>/i.exec(html);
  $("ifr").srcdoc = m ? m[0] + boot + html.slice(m[0].length) : boot + html;
}
$("fGorus").onclick = () => openGorus(openId);
$("back").onclick = () => { const was = openId; clearInterval(holdTimer); if (was) release(was); closeSubs(); openId = null; $("frame").hidden = true; $("ifr").srcdoc = ""; if (window.__dlxReloadOnBack) { location.reload(); return; } showTasks(was); if (was) finishCheck(was); loadDurum().then((ch) => { if (ch && !openId) showTasks(); }); };

// ---------- ISTEK 22–23: admin screen (only on a device in index.admin that holds the admin key; the server checks both again) ----------
// 05.12 (Resul: the bars at the top take too much of the screen): on a reading page (guide) the top bar hides while
// reading down and comes back when scrolling up or near the top
let hdrY = 0;
function headerOnScroll(task, y) {
  const hd = document.querySelector("#frame header"); if (!hd) return;
  const t = index && index.tasks.find((x) => x.id === task);
  if (!t || !t.guide) { hd.hidden = false; return; }
  if (y < 80 || y < hdrY - 40) hd.hidden = false; else if (y > hdrY + 40) hd.hidden = true;
  if (Math.abs(y - hdrY) > 40 || y < 80) hdrY = y;
}
async function openSealed(b64, k) { // a value build.mjs sealed with the admin secret (base64: iv + AES-GCM of gzip)
  const buf = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: buf.slice(0, 12) }, k, buf.slice(12));
  return (await new Response(new Blob([plain]).stream().pipeThrough(new DecompressionStream("gzip"))).text()).trim();
}
async function teamPassword() {
  const ak = await kvGet("adminkey"); if (!ak || !index.teamAdmin) return null;
  return openSealed(index.teamAdmin, await derive(ak));
}
// 12.12 (Resul: "every unfinished test should always show on my devices; I don't want passwords or links"): index.lockAdmin
// holds the lock secrets sealed with the admin secret (build.mjs). An admin device (hash in index.admin and the key from the
// server) opens them and keeps the lock keys, so locked tests show and open there with no link. A key that no longer matches
// its secret is replaced. The derived admin key is kept, so the slow derivation runs only when the admin key changes.
async function adminLocks() {
  if (!index || !index.lockAdmin || !(await isAdminDev())) return 0;
  let k, n = 0;
  try {
    const ak = await kvGet("adminkey"), h = await h16("ak:" + ak), c = await kvGet("adminck");
    if (c && c.h === h && c.k) k = c.k; else { k = await derive(ak); await kvSet("adminck", { h, k }); }
  } catch (e) { return 0; }
  for (const [lid, b64] of Object.entries(index.lockAdmin)) {
    try {
      const sec = await openSealed(b64, k), h = await h16("lock:" + sec);
      if ((await kvGet("lockh-" + lid)) === h && (await kvGet("lock-" + lid))) continue;
      await kvSet("lock-" + lid, await derive(sec)); await kvSet("lockh-" + lid, h); n++;
    } catch (e) {}
  }
  return n;
}
async function copyTeamLink(btn) {
  let pw = null; try { pw = await teamPassword(); } catch (e) {}
  if (!pw) { alert("Girêdan nehat vekirin. · Bağlantı açılamadı (yönetici anahtarı yok)."); return; }
  if (!teamKey) { try { teamKey = await derive(pw); await kvSet("teamkey", teamKey); } catch (e) {} }
  const link = location.origin + location.pathname + "#deng." + pw;
  let ok = false; try { await navigator.clipboard.writeText(link); ok = true; } catch (e) {}
  if (ok) { const t0 = btn.textContent; btn.textContent = "✓ Hat kopîkirin · Kopyalandı"; setTimeout(() => { btn.textContent = t0; }, 2500); }
  else prompt("Girêdanê kopî bike · Bağlantıyı kopyala:", link);
}
// 12.12: an iPhone home-screen app keeps its storage apart from Safari and from in-app browsers, so a test link tapped in a
// chat never reaches it; the same link can be pasted here once. A lock key is kept only if it opens one of its tests.
async function pasteLink() {
  const v = prompt("Girêdana ku ji te re hatiye şandin li vir bi cih bike.\nSana gönderilen bağlantıyı buraya yapıştır.");
  if (!v) return;
  let h = v.trim(); const i = h.indexOf("#"); if (i >= 0) h = h.slice(i + 1);
  try { h = decodeURIComponent(h); } catch (e) {}
  const bang = h.indexOf("!"); let ok = 0, bad = 0;
  if (bang >= 0) for (const pair of h.slice(bang + 1).split(",")) {
    const [lid, sec] = pair.split("="); if (!lid || !sec) continue;
    if (lid === "yonetim") { await kvSet("adminkey", sec); ok++; continue; }
    try {
      const k = await derive(sec), t = index.tasks.find((x) => x.lock === lid && x.file && !x.old);
      if (t && navigator.onLine) await openFile(t.file, k); // a wrong key throws here
      await kvSet("lock-" + lid, k); ok++;
    } catch (e) { bad++; }
  }
  const head = bang >= 0 ? h.slice(0, bang) : h, dot = head.indexOf(".");
  if (dot > 0) { try { teamKey = await derive(head.slice(dot + 1)); await kvSet("teamkey", teamKey); ok++; } catch (e) {} }
  if (!ok) { alert("Ev girêdan nehat naskirin. · Bu bağlantı tanınmadı."); return; }
  toast((bad ? "⚠ Hin kilît nehatin naskirin. · Bazı anahtarlar tanınmadı. " : "") + "✓ Girêdan hat bicihkirin; testên nû di lîsteyê de ne. · Bağlantı eklendi; yeni testler listede.", 6000);
  showTasks(); download();
}
async function askTeamLink(t) {
  // the owner's device opens group tasks with no link at all
  if (await isAdminDev()) { try { const pw = await teamPassword(); if (pw) { const k = await derive(pw); await openFile(t.file, k); teamKey = k; await kvSet("teamkey", k); return; } } catch (e) {} }
  const v = prompt("Ev beş tenê ji bo koma WhatsAppê ye. Girêdana ji komê kopî bike û li vir bi cih bike.\nBu bölüm WhatsApp grubu için. Gruptaki bağlantıyı kopyalayıp buraya yapıştır.");
  if (!v) return;
  let h = v.trim(); const i = h.indexOf("#"); if (i >= 0) h = h.slice(i + 1);
  try { h = decodeURIComponent(h); } catch (e) {}
  const bang = h.indexOf("!"); if (bang > 0) h = h.slice(0, bang);
  const dot = h.indexOf("."); const tk = dot > 0 ? h.slice(dot + 1) : h;
  if (!tk) return;
  try { const k = await derive(tk); await openFile(t.file, k); teamKey = k; await kvSet("teamkey", k); }
  catch (e) { alert("Ev girêdan nehat naskirin. · Bu bağlantı tanınmadı."); }
}
async function isAdminDev() { return (index.admin || []).includes(await h16(uid)) && !!(await kvGet("adminkey")); }
async function adminSend(op, t, extra) { // one signed "yonetim" record; the server applies it only for an admin uid with a valid signature
  const ak = await kvGet("adminkey"); if (!ak) return false;
  const at = new Date().toISOString(), path = op + ":" + (t || "*"), imza = await hmacHex(ak, path + "|" + at);
  await tx("out", "readwrite", (s) => { s.put({ id: "yonetim-" + Date.now().toString(36) + Math.random().toString(36).slice(2, 5), uid, name, task: "yonetim", path, op: "set", data: { op, t, imza, ...(extra || {}) }, at, sent: 0 }); });
  const c = (durum.ctl = durum.ctl || {}); c.kapali = c.kapali || {}; c.tene = c.tene || {}; c.kapan = c.kapan || {};
  if (op === "kapat") c.kapali[t] = at; else if (op === "ac") { delete c.kapali[t]; delete c.tene[t]; }
  else if (op === "tene") c.tene[t] = extra.h; else if (op === "kapan") c.kapan[t] = extra.n; else if (op === "hemu") c.hemu = !!extra.on;
  await sync(); return true;
}
async function adminView() {
  if (!(await isAdminDev())) return;
  const ov = overlay("admin"), x = el("button", null, "✕ Bigire · Kapat"); x.type = "button"; x.onclick = () => { ov.remove(); showTasks(); };
  ov.append(x, el("h2", null, "Rêveberî · Yönetim"), el("p", "small", "Tenê li vê cîhazê xuya dibe. · Yalnız bu cihazda görünür."));
  if (!v2()) { ov.append(el("p", null, "Server v2 hîn ne amade ye. · Sunucu v2 henüz yayında değil; eylemler eski yolla (Bitenler'deki düğmeler).")); return; }
  // people (22): live counts since the last build from ?q=yonetim; names where a person's device hash is known
  const ppl = el("div", "card"); ppl.append(el("h3", null, "Kes · Kişiler")); ov.append(ppl);
  let info = {};
  try {
    const at = new Date().toISOString(), imza = await hmacHex(await kvGet("adminkey"), "yonetim|" + at);
    info = await (await fetch(index.endpoint + "?q=yonetim&u=" + encodeURIComponent(uid) + "&at=" + encodeURIComponent(at) + "&imza=" + imza, { cache: "no-store" })).json();
  } catch (e) { ppl.append(el("p", "small", "Nehat xwendin · Okunamadı (internet?)")); }
  const nm = {}; for (const p of index.people || []) for (const d of [].concat(p.dev || [])) nm[d] = p.d;
  const hs = Object.entries(info.h || {}).sort((a, b) => b[1].n - a[1].n);
  const tb = el("table", "small"); tb.style.cssText = "width:100%;border-collapse:collapse";
  tb.append(el("tr", null, ""));
  tb.lastChild.innerHTML = "<th align=left>Kes · Kişi</th><th>Bersiv · Cevap</th><th>Kar · Görev</th><th>Ziman · Dil</th><th>Dawî · Son</th>";
  for (const [h, o] of hs) { const tr = el("tr"); for (const v of [nm[h] || h.slice(0, 6), o.n, o.gorev, ((info.ziman || {})[h] || {}).n || "", (o.son || "").slice(5, 16).replace("T", " ")]) tr.append(el("td", null, String(v))); tb.append(tr); }
  ppl.append(hs.length ? tb : el("p", "small", "Hîn tune · Henüz kayıt yok"), el("p", "small", "Güven ve doğruluk ölçüleri: kontrol/hub/gonullu/istatistik.py (Mac)."));
  // tasks (23): open / closed / only chosen, auto-close count, master switch
  const c = durum.ctl || {}, tk = el("div", "card"); tk.append(el("h3", null, "Kar · İşler")); ov.append(tk);
  const all = el("label", "row"), cb = el("input"); cb.type = "checkbox"; cb.checked = !!c.hemu;
  cb.onchange = async () => { if (cb.checked && !confirm("Hemû kar ji bo hemûyan bigire? · Bütün işler herkese kapansın mı?")) { cb.checked = false; return; } await adminSend("hemu", "*", { on: cb.checked }); };
  all.append(cb, el("b", null, " ⏸ Hemûyan bigire · Hepsini kapat")); tk.append(all);
  for (const t of index.tasks) {
    if (t.guide || t.old) continue;
    const row = el("div", "row"); row.style.cssText = "flex-wrap:wrap;gap:6px;align-items:center;border-top:1px solid var(--line);padding:6px 0";
    const sel = el("select"); for (const [v, l] of [["ac", "Herkese açık"], ["kapat", "Herkese kapalı"], ["tene", "Yalnız seçilenler"]]) { const o = el("option", null, l); o.value = v; sel.append(o); }
    sel.value = (c.kapali || {})[t.id] ? "kapat" : (c.tene || {})[t.id] ? "tene" : "ac";
    const pick = el("div", "small"); pick.hidden = sel.value !== "tene";
    for (const [h] of hs) { const l = el("label"), q = el("input"); q.type = "checkbox"; q.value = h; q.checked = ((c.tene || {})[t.id] || []).includes(h); l.append(q, " " + (nm[h] || h.slice(0, 6)) + " "); pick.append(l); }
    const ok = el("button", null, "Tomar bike · Kaydet"); ok.type = "button"; ok.hidden = sel.value !== "tene";
    ok.onclick = async () => { const h = [...pick.querySelectorAll("input:checked")].map((q) => q.value); await adminSend("tene", t.id, { h }); ok.textContent = "✓"; };
    sel.onchange = async () => { pick.hidden = ok.hidden = sel.value !== "tene"; if (sel.value !== "tene") await adminSend(sel.value, t.id); };
    const kp = el("select"); for (const n of [0, 1, 2, 3]) { const o = el("option", null, n ? n + " kes · kişi bitirince kapan" : "Kendiliğinden kapanmaz"); o.value = n; kp.append(o); }
    kp.value = String((c.kapan || {})[t.id] ?? t.kapan ?? 0); kp.onchange = () => adminSend("kapan", t.id, { n: Number(kp.value) });
    row.append(el("b", null, t.ku), sel, kp, pick, ok); tk.append(row);
  }
}

// ---------- ISTEK 20: finish screen (once per task): thanks, fireworks, a real sourced quote without repeats, points ----------
async function finishCheck(id) {
  try {
    const t = index.tasks.find((x) => x.id === id); if (!t || t.guide || (await kvGet("fin-" + id))) return;
    const sc = await score(await findMe()), p = sc.prog[id] || {}; if (!(p.tot > 0 && p.n >= p.tot)) return;
    await kvSet("fin-" + id, Date.now()); finishView(t, p.n);
  } catch (e) {}
}
async function finishView(t, pts) {
  const qs = index.sozler || [], seen = (await kvGet("sozSeen")) || [];
  let pool = qs.filter((q) => !seen.includes(q.id)); if (!pool.length) { pool = qs; await kvSet("sozSeen", []); }
  const q = pool.length ? pool[Math.floor(Math.random() * pool.length)] : null; if (q) await kvSet("sozSeen", [...((await kvGet("sozSeen")) || []), q.id]);
  const ov = overlay("finish"); ov.style.textAlign = "center";
  const cv = el("canvas"); cv.style.cssText = "position:fixed;inset:0;width:100%;height:100%;pointer-events:none"; ov.append(cv);
  ov.append(el("h2", null, "Destê te sax be! · Eline sağlık!"), el("p", null, `${t.ku} qediya · bitti. +${pts} xal · puan`));
  if (q) { const b = el("blockquote"); b.style.cssText = "margin:18px auto;max-width:520px;font-size:1.1rem";
    b.append(el("p", null, "“" + (q.ku || q.ku_werger) + "”"), q.tr ? el("p", "tr", q.tr) : "", el("p", "small", "— " + q.who + (q.source ? " · " + q.source : ""))); ov.append(b); }
  const nx = el("button", "primary", "Karê din · Sıradaki iş"), cl = el("button", null, "Bigire · Kapat"); nx.type = cl.type = "button";
  nx.onclick = () => { ov.remove(); setTab("mal"); }; cl.onclick = () => ov.remove(); ov.append(el("div", "row", ""), nx, " ", cl);
  cv.remove(); fireworks(ov);
}

// ---------- ISTEK 9: swipes. Card right = keep for later (pin, toggles), card left = not now (7 days, 5 s undo). Frame left edge -> back ----------
function swipeToast(txt, undoFn) {
  const d = el("div", null, txt); d.style.cssText = "position:fixed;left:12px;right:12px;bottom:calc(76px + env(safe-area-inset-bottom,0px));z-index:40;background:var(--fg);color:var(--bg);padding:10px 14px;border-radius:12px;display:flex;gap:10px;align-items:center;justify-content:space-between";
  if (undoFn) { const u = el("button", null, "Vegerîne · Geri al"); u.type = "button"; u.onclick = () => { d.remove(); undoFn(); }; d.append(u); }
  document.body.append(d); setTimeout(() => d.remove(), 5000);
}
async function swipeCard(id, dir) {
  if (dir > 0) { const p = (await kvGet("pin")) || [], on = !p.includes(id); await kvSet("pin", on ? [id, ...p] : p.filter((x) => x !== id)); toast(on ? "⭐ Ji bo paşê · Sonraya ayrıldı (üstte)" : "⭐ rakirin · kaldırıldı"); showTasks(); return; }
  const z = (await kvGet("snooze")) || {}; z[id] = Date.now() + 7 * 864e5; await kvSet("snooze", z); showTasks();
  swipeToast("7 roj veşartî: Profîl → Veşartî · 7 gün gizlendi: Profil → Gizlenenler", async () => { const y = (await kvGet("snooze")) || {}; delete y[id]; await kvSet("snooze", y); showTasks(); });
}
// 05.12 (Resul: "turn off the hide-for-7-days swipe, I cannot find hidden cards; swipe between the bottom tabs instead"):
// a sideways swipe on the main screen moves to the next/previous tab; cards are no longer swiped
(function swipes() {
  let x0 = 0, y0 = 0, ok = false, last = 0;
  document.addEventListener("touchstart", (e) => {
    const t = e.touches[0]; x0 = t.clientX; y0 = t.clientY;
    const tg = e.target;
    ok = e.touches.length === 1 && $("frame").hidden && !!$("tabbar") && !$("tabbar").hidden &&
      !(tg.closest && tg.closest("input,textarea,select,.signs,[data-noswipe]")) && !document.querySelector("#onboard,#pushask");
    // a strip that scrolls sideways keeps its own swipe
    for (let n = tg; ok && n && n !== document.body; n = n.parentElement) if (n.scrollWidth > n.clientWidth + 2 && /auto|scroll/.test(getComputedStyle(n).overflowX)) ok = false;
  }, { passive: true });
  document.addEventListener("touchend", (e) => {
    if (!ok) return; ok = false;
    const t = e.changedTouches[0], dx = t.clientX - x0, dy = t.clientY - y0;
    if (Date.now() - last < 500) return;
    if (Math.abs(dx) < 70 || Math.abs(dx) < 2 * Math.abs(dy)) return;
    const ids = [...$("tabbar").children].filter((b) => !b.hidden).map((b) => b.dataset.tab), i = ids.indexOf(tab);
    const to = ids[i + (dx < 0 ? 1 : -1)];
    if (i < 0 || !to) return;
    last = Date.now(); setTab(to);
  }, { passive: true });
})();
async function snoozedCard() { // Profile: hidden tasks come back from here
  const z = (await kvGet("snooze")) || {}, ids = Object.keys(z).filter((k) => z[k] > Date.now()); if (!ids.length) return null;
  const c = el("div", "card"); c.append(el("b", null, "Veşartî · Gizlenenler"));
  for (const id of ids) { const t = index.tasks.find((x) => x.id === id); if (!t) continue; const b = el("button", null, "↩ " + t.ku); b.type = "button";
    b.onclick = async () => { const y = (await kvGet("snooze")) || {}; delete y[id]; await kvSet("snooze", y); b.remove(); }; c.append(b); }
  return c;
}

// ---------- listening helper (ISTEK 31–35, 02.12): injected into every task page; acts only on "ol#l > li" listening lists ----------
// 31: pause() on a never-loaded <audio> (networkState EMPTY) starts its resource selection; the pages pause all 125 data: clips on every
// answer and every play, which loads ~13 MB at once and freezes the phone. Pausing an already paused element now does nothing.
const LISTEN = String.raw`(function(){var P=HTMLMediaElement.prototype.pause;HTMLMediaElement.prototype.pause=function(){if(this.paused)return;return P.call(this);};
var K="dlx-loop",LOOPS=[1,2,3,5],last=null,bar=null,ready=false;
function loops(){var v=+localStorage.getItem(K);return LOOPS.indexOf(v)>=0?v:3;}
function items(){return Array.prototype.slice.call(document.querySelectorAll("ol#l > li"));}
function answered(li){return !!li.querySelector(".b button[aria-pressed=true]");}
function num(li){var b=li.querySelector(".b button[data-q]");return b?b.dataset.q:String(items().indexOf(li)+1);}
// 04.12 (Resul: after some answers the list stops moving, the sound stops, and further taps play earlier clips): one current clip,
// one scroll per answer, clips far from the screen give their media back (WebKit keeps a player per loaded clip), every step guarded.
var cur=null,BUSY=0;
function src(a){if(a&&!a.getAttribute("src")&&a._src){a.src=a._src;}}
function rel(a){try{if(a&&a._used&&a!==cur&&a.paused&&a.getAttribute("src")){a._src=a._src||a.getAttribute("src");a.removeAttribute("src");a.load();}}catch(e){}}
function stopOthers(a){document.querySelectorAll("audio").forEach(function(x){try{if(x!==a&&!x.paused)x.pause();}catch(e){}});}
// 05.12 (Resul: "a speed change goes back to 1x on the next clip"): the last speed chosen in the player's menu stays for every clip
// 05.12 later (Resul): the speed belongs to one task only; another task starts at normal speed
var RK="dlx-rate-"+(window.DLX_TASK||"x");function rate(){var v=+localStorage.getItem(RK);return v>=0.25&&v<=4?v:1;}
function setRate(a){try{var r=rate();if(a.defaultPlaybackRate!==r)a.defaultPlaybackRate=r;if(a.playbackRate!==r)a.playbackRate=r;}catch(e){}}
document.addEventListener("ratechange",function(e){var a=e.target;if(!(a instanceof HTMLMediaElement)||a.seeking)return;var r=a.playbackRate;if(r>=0.25&&r<=4&&r!==rate()&&!a._rl){localStorage.setItem(RK,String(r));document.querySelectorAll("audio").forEach(function(x){if(x!==a){x._rl=1;setRate(x);x._rl=0;}});}},true);
document.addEventListener("loadedmetadata",function(e){var a=e.target;if(a instanceof HTMLMediaElement){a._rl=1;setRate(a);a._rl=0;}},true);
function start(a){setRate(a);var tried=0;function go(){var p;try{p=a.play();}catch(e){return;}if(p&&p.catch)p.catch(function(e){
 if(e&&e.name!=="AbortError"&&a===cur&&!tried++){try{src(a);a.load();}catch(_){}setTimeout(function(){if(a===cur&&a.paused)go();},150);}});}go();}
function see(li,smooth){try{li.scrollIntoView({block:"center",behavior:smooth?"smooth":"auto"});}catch(e){try{li.scrollIntoView();}catch(_){}}}
function playLi(li,scroll){if(!li)return;var a=li.querySelector("audio");
 if(a){cur=a;src(a);stopOthers(a);a._t=1;try{a.currentTime=0;}catch(e){}start(a);}
 if(scroll!==false){see(li,true);var t=++BUSY;setTimeout(function(){if(t!==BUSY)return;var r=li.getBoundingClientRect();if(r.bottom<0||r.top>innerHeight||r.top<-20||r.bottom>innerHeight+20)see(li,false);},900);}}
function el(t,c,x){var e=document.createElement(t);if(c)e.style.cssText=c;if(x)e.textContent=x;return e;}
var BTN="font:inherit;font-size:.85rem;padding:4px 10px;border-radius:999px;border:1px solid var(--line,#ccc);background:var(--panel,#fff);color:var(--fg,#222);cursor:pointer";
function paintBar(){if(!bar)return;var L=items(),maxA=-1;L.forEach(function(li,i){if(answered(li))maxA=i;});
 var sk=L.filter(function(li,i){return i<maxA&&!answered(li);});
 var box=bar.querySelector("[data-sk]");box.textContent="";
 if(sk.length){box.append(el("span","color:var(--muted,#666);font-size:.85rem","Mayî · Atlanan ("+sk.length+"):"));
  sk.slice(0,40).forEach(function(li){var b=el("button",BTN+";padding:2px 8px;margin:0 2px","#"+num(li));b.type="button";b.onclick=function(){playLi(li);};box.append(b);});
  if(sk.length>40)box.append(el("span","","…"));}
 var u=bar.querySelector("[data-undo]");u.hidden=!(last&&canUndo());}
function canUndo(){try{return typeof ans==="object"&&typeof paint==="function"&&typeof TASK==="string";}catch(e){return false;}}
function undo(){if(!last||!canUndo())return;var q=last.q,li=last.li;last=null;try{delete ans[q];paint();}catch(e){}
 try{window.claude&&claude.use("db").then(function(db){if(db)db.doc(TASK+"/q"+q).delete().catch(function(){});});}catch(e){}
 playLi(li);paintBar();}
function setup(){var L=items();if(!L.length||!L[0].querySelector("audio"))return;
 var st=document.createElement("style");st.textContent=".b button{min-height:58px;font-size:1.05rem}";document.head.append(st);
 bar=el("div","display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-top:6px");
 var u=el("button",BTN,"↶ Paşve · Geri al");u.type="button";u.dataset.undo=1;u.hidden=true;u.onclick=undo;
 var lp=el("button",BTN);lp.type="button";var sl=function(){lp.textContent="🔁 "+loops()+"×";lp.title="Çend caran dubare bibe · Kaç kez tekrar";};sl();
 lp.onclick=function(){var v=LOOPS[(LOOPS.indexOf(loops())+1)%LOOPS.length];localStorage.setItem(K,v);sl();};
 var sk=el("div","display:flex;flex-wrap:wrap;gap:4px;align-items:center;flex-basis:100%");sk.dataset.sk=1;
 bar.append(u,lp,sk);var top=document.querySelector(".top");(top||L[0].parentNode).insertAdjacentElement(top?"beforeend":"beforebegin",bar);
 // 32: answering moves to the next clip at once, inside the tap (iOS keeps the tap's permission to play); the page's own go() is
 // switched off so only one scroll runs; the page's onclick (saving) has already run when this bubbles up
 try{if(typeof window.go==="function")window.go=function(){};}catch(e){}
 document.addEventListener("click",function(e){var b=e.target.closest&&e.target.closest(".b button");if(!b)return;var li=b.closest("li");if(!li||!li.parentNode||li.parentNode.id!=="l")return;
  last={q:b.dataset.q,li:li};var nx=li.nextElementSibling;
  try{if(nx)playLi(nx);else{stopOthers(null);cur=null;}}catch(err){}
  setTimeout(function(){try{paintBar();}catch(err){}},0);});
 // 33: only the current clip replays from the start until it has played loops() times
 document.addEventListener("ended",function(e){var a=e.target;if(!(a instanceof HTMLMediaElement)||a!==cur)return;a._t=a._t||1;if(a._t<loops()){a._t++;try{a.currentTime=0;}catch(_){}start(a);}},true);
 // a clip started by hand (its own play button) becomes the current one
 document.addEventListener("play",function(e){var a=e.target;if(!(a instanceof HTMLMediaElement))return;a._used=1;a._rl=1;setRate(a);a._rl=0;if(a!==cur){cur=a;a._t=1;}},true);
 // clips more than a screen away from view give their media back; they get it again before they come into view
 try{var io=new IntersectionObserver(function(es){es.forEach(function(x){var a=x.target;if(x.isIntersecting)src(a);else rel(a);});},{rootMargin:"150% 0px"});
  L.forEach(function(li){var a=li.querySelector("audio");if(a)io.observe(a);});}catch(e){}
 new MutationObserver(function(){if(ready)paintBar();}).observe(document.getElementById("l"),{subtree:true,attributes:true,attributeFilter:["aria-pressed"]});
 // 35: reopening returns to the first clip after the last answered one (answers arrive from the db shortly after load)
 var t0=Date.now(),seen=-1,stable=0;(function wait(){var n=document.querySelectorAll(".b button[aria-pressed=true]").length;stable=n===seen?stable+1:0;seen=n;
  if(stable<3&&Date.now()-t0<6000)return setTimeout(wait,300);ready=true;paintBar();
  var L2=items(),maxA=-1;L2.forEach(function(li,i){if(answered(li))maxA=i;});var to=L2[maxA+1];if(maxA>=0&&to)to.scrollIntoView({block:"center"});})();}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",setup);else setup();})();`;

// ISTEK 10: every page reports its scroll place; reopening returns there (listening lists use LISTEN's own resume instead)
const POS = String.raw`(function(){var last=-1;setInterval(function(){var y=Math.round(scrollY);if(y!==last){last=y;parent.postMessage({dlx:1,id:0,op:"pos",y:y,h:document.documentElement.scrollHeight},"*");}},500);
var Y=window.DLX_POS||0;if(Y<200)return;function go(){if(document.querySelector("ol#l > li audio"))return true;if(document.documentElement.scrollHeight>=Y+innerHeight*0.5){scrollTo(0,Y);top();return true;}return false;}
function top(){var b=document.createElement("button");b.type="button";b.textContent="⤒ Serî · Başa";b.style.cssText="position:fixed;right:12px;bottom:16px;z-index:9;font:600 14px system-ui;padding:8px 12px;border-radius:999px;border:1px solid #bbb;background:#fff;color:#222";
 b.onclick=function(){scrollTo({top:0,behavior:"smooth"});b.remove();};document.body.append(b);setTimeout(function(){b.remove();},8000);}
function start(){if(go())return;var t0=Date.now(),mo=new MutationObserver(function(){if(go()||Date.now()-t0>10000)mo.disconnect();});mo.observe(document.documentElement,{childList:true,subtree:true});setTimeout(function(){mo.disconnect();go();},10000);}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",start);else start();})();
// 05.12 (Resul): a swipe from the left edge to the right goes back to the task list, like the Back button
(function(){var ex=-1,ey=0,ar=null;
function arrow(){if(ar)return ar;ar=document.createElement("div");ar.textContent="‹";ar.style.cssText="position:fixed;left:0;top:50%;z-index:99;width:44px;height:44px;margin-top:-22px;border-radius:50%;background:rgba(47,107,79,.9);color:#fff;font:700 30px/40px system-ui;text-align:center;pointer-events:none;opacity:0;transform:translateX(-44px)";document.body.append(ar);return ar;}
addEventListener("touchstart",function(e){ex=-1;if(e.touches.length!==1)return;var t=e.touches[0];if(t.clientX<=28){ex=t.clientX;ey=t.clientY;}},{passive:true});
addEventListener("touchmove",function(e){if(ex<0||e.touches.length!==1)return;var t=e.touches[0],dx=t.clientX-ex,dy=t.clientY-ey;if(Math.abs(dy)>60&&Math.abs(dy)>dx){ex=-1;if(ar)ar.style.opacity=0;return;}
 var a=arrow(),k=Math.max(0,Math.min(1,dx/90));a.style.opacity=k;a.style.transform="translateX("+(-44+54*k)+"px)";},{passive:true});
addEventListener("touchend",function(e){if(ex<0)return;var t=e.changedTouches[0],dx=t.clientX-ex,dy=t.clientY-ey;ex=-1;if(ar){ar.style.opacity=0;ar.style.transform="translateX(-44px)";}
 if(dx>90&&Math.abs(dy)<80)parent.postMessage({dlx:1,id:0,op:"back"},"*");},{passive:true});
addEventListener("touchcancel",function(){ex=-1;if(ar)ar.style.opacity=0;},{passive:true});
})();`;

// ---------- the db the task page sees ----------
const SHIM = `(function(){var n=0,pend={},subs={};
function call(op,o){return new Promise(function(res,rej){var id=++n;pend[id]={res:res,rej:rej};parent.postMessage(Object.assign({dlx:1,id:id,op:op},o||{}),"*");});}
addEventListener("message",function(e){var m=e.data;if(!m||e.source!==parent)return;
 if(m.dlx===2&&pend[m.id]){var p=pend[m.id];delete pend[m.id];m.ok?p.res(m.out):p.rej(new Error(m.err));}
 if(m.dlx===3&&subs[m.id])subs[m.id](m.snap);});
function clone(d){return d===undefined?d:JSON.parse(JSON.stringify(d));}
function dsnap(path,x){return{id:path.split("/").pop(),exists:!!x.exists,data:function(){return x.data;}};}
function csnap(x){var docs=x.docs.map(function(d){return{id:d.id,exists:true,data:function(){return d.data;}};});return{docs:docs,size:docs.length,empty:!docs.length,forEach:function(f){docs.forEach(f);}};}
function sub(path,wrap,cb){var id=++n;subs[id]=function(x){cb(wrap(x));};parent.postMessage({dlx:1,id:id,op:"sub",path:path},"*");return function(){delete subs[id];parent.postMessage({dlx:1,id:++n,op:"unsub",sid:id},"*");};}
function ref(path){var isDoc=path.split("/").length%2===0,r={path:path,id:path.split("/").pop()};
 if(isDoc){r.get=function(){return call("get",{path:path}).then(function(x){return dsnap(path,x);});};
  r.set=function(d){return call("set",{path:path,data:clone(d)});};r.update=function(d){return call("update",{path:path,data:clone(d)});};
  r.delete=function(){return call("delete",{path:path});};r.onSnapshot=function(cb){return sub(path,function(x){return dsnap(path,x);},cb);};
  r.collection=function(c){return ref(path+"/"+c);};}
 else{r.doc=function(d){return ref(path+"/"+d);};r.get=function(){return call("get",{path:path}).then(csnap);};
  r.onSnapshot=function(cb){return sub(path,csnap,cb);};}
 return r;}
var init=call("init");
var db={doc:ref,collection:ref};
var user={id:function(){return init.then(function(i){return i.uid;});},isOwner:function(){return Promise.resolve(false);},canEdit:function(){return Promise.resolve(false);},
 me:function(){return init.then(function(i){return{id:i.uid,name:i.name||""};});},profiles:function(ids){return call("profiles",{ids:ids}).then(function(x){return x.ps||{};});}};
window.claude={use:function(name){return init.then(function(){if(name==="db")return db;if(name==="user")return user;return null;});}};
window.dlxDiag=function(){};
})();`;

const k = (task, path) => task + "|" + path;
const isPlain = (x) => x && typeof x === "object" && !Array.isArray(x);
function merge(a, b) {
  const out = isPlain(a) ? { ...a } : {};
  for (const [kk, v] of Object.entries(b || {})) {
    if (isPlain(v) && v.__delete__ === true) delete out[kk];
    else out[kk] = isPlain(v) && isPlain(out[kk]) ? merge(out[kk], v) : v;
  }
  return out;
}
const docGet = (task, path) => tx("docs", "readonly", (s) => req(s.get(k(task, path))));
async function collGet(task, path) {
  const pre = k(task, path) + "/";
  const range = IDBKeyRange.bound(pre, pre + "￿");
  const [keys, vals] = await tx("docs", "readonly", (s) => Promise.all([req(s.getAllKeys(range)), req(s.getAll(range))]));
  const docs = [];
  keys.forEach((kk, i) => { const rest = kk.slice(pre.length); if (!rest.includes("/")) docs.push({ id: rest, data: vals[i] }); });
  return { docs };
}
async function write(task, path, op, data) {
  let doc = null;
  await tx("docs", "readwrite", async (s) => {
    const old = await req(s.get(k(task, path)));
    if (op === "delete") s.delete(k(task, path));
    else { doc = op === "update" ? merge(old, data) : data; s.put(doc, k(task, path)); }
  });
  const rec = { id: uid + "-" + Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 7), uid, name, task, path, op: op === "delete" ? "delete" : "set", data: doc, at: new Date().toISOString(), sent: 0 };
  await tx("out", "readwrite", (s) => { s.put(rec); });
  notify(task, path);
  queueSync();
}
const subs = {};
function closeSubs() { for (const kk of Object.keys(subs)) delete subs[kk]; }
async function snapFor(task, path) {
  if (path.split("/").length % 2 === 0) { const d = await docGet(task, path); return { exists: d !== undefined, data: d === undefined ? null : d }; }
  return collGet(task, path);
}
async function notify(task, path) {
  const parent = path.split("/").slice(0, -1).join("/");
  for (const [id, s] of Object.entries(subs)) {
    if (s.task !== task || (s.path !== path && s.path !== parent)) continue;
    try { $("ifr").contentWindow.postMessage({ dlx: 3, id: Number(id), snap: await snapFor(task, s.path) }, "*"); } catch (e) {}
  }
}
window.addEventListener("message", async (e) => {
  const m = e.data, win = $("ifr").contentWindow;
  if (!m || m.dlx !== 1 || e.source !== win || !openId) return;
  const task = openId;
  const reply = (r) => { try { win.postMessage({ dlx: 2, id: m.id, ...r }, "*"); } catch (err) {} };
  try {
    let out = {};
    if (m.op === "init") out = { db: true, uid, owner: false, name };
    else if (m.op === "get") out = await snapFor(task, m.path);
    else if (m.op === "set" || m.op === "update" || m.op === "delete") { await write(task, m.path, m.op, m.data); $("fst").textContent = "✓ tomar bû · kaydedildi"; }
    else if (m.op === "sub") { subs[m.id] = { task, path: m.path }; win.postMessage({ dlx: 3, id: m.id, snap: await snapFor(task, m.path) }, "*"); return; }
    else if (m.op === "unsub") { delete subs[m.sid]; return; }
    else if (m.op === "profiles") out = { ps: Object.fromEntries((m.ids || []).filter((x) => x === uid).map((x) => [x, { name }])) };
    else if (m.op === "diag") return;
    else if (m.op === "back") { if (!$("frame").hidden) $("back").click(); return; }
    else if (m.op === "pos") { kvSet("pos-" + task, { y: m.y, h: m.h, at: Date.now() }); headerOnScroll(task, m.y); return; }
    reply({ ok: true, out });
  } catch (err) { reply({ ok: false, err: String((err && err.message) || err) }); }
});

// ---------- sending ----------
let syncTimer = null, syncing = false;
function queueSync() { clearTimeout(syncTimer); syncTimer = setTimeout(sync, 3000); }
const outAll = () => tx("out", "readonly", (s) => req(s.getAll()));
async function refreshSync(msg) {
  const all = await outAll(); const wait = all.filter((r) => !r.sent).length;
  // 12.12: the status line lives in the Profile card while Profile is open and is gone after it; never throw for that
  const txt = msg || (wait
    ? `⏳ ${wait} li benda şandinê · gönderilmeyi bekliyor${navigator.onLine ? "" : " (bê înternet · internet yok)"}`
    : all.length ? "✓ Hemû hatin şandin · Hepsi gönderildi" : "Hîn tiştek tune · Henüz bir şey yok");
  { const sy = $("sync"); if (sy) sy.textContent = txt; }
  { const sn = $("sendNow"); if (sn) sn.disabled = !wait || !navigator.onLine || !(index && index.endpoint); }
  const d = $("syncdot"); if (d) { d.textContent = wait ? "● " + wait : "●"; d.style.color = wait ? "var(--warn)" : "var(--ok)"; d.title = txt; }
}
async function sync() {
  if (syncing || !index || !index.endpoint || !navigator.onLine) { refreshSync(); return; }
  syncing = true;
  try {
    const all = (await outAll()).filter((r) => !r.sent);
    // one record per document is enough: each record carries the whole document after the change
    const last = {}; for (const r of all) last[r.task + "|" + r.path] = r;
    const recs = Object.values(last).map(({ sent, ...r }) => r);
    for (let i = 0; i < recs.length; i += 40) {
      // no-cors: the answer cannot be read, so a sent record is "sent", not "arrived"; the local copy stays
      await fetch(index.endpoint, { method: "POST", mode: "no-cors", headers: { "Content-Type": "text/plain;charset=utf-8" }, body: JSON.stringify({ v: 1, app: "deng-defter", recs: recs.slice(i, i + 40) }) });
    }
    const now = Date.now();
    await tx("out", "readwrite", (s) => { for (const r of all) s.put({ ...r, sent: now }); });
  } catch (e) {}
  syncing = false; refreshSync();
}
$("sendNow").onclick = sync;
addEventListener("online", () => { refreshSync(); sync(); });
addEventListener("offline", () => refreshSync());
setInterval(() => { if (navigator.onLine) sync(); }, 60000);

// Share everything as a file (WhatsApp or anywhere): works even before the online channel exists
$("share").onclick = async () => {
  const docs = await tx("docs", "readonly", (s) => Promise.all([req(s.getAllKeys()), req(s.getAll())]));
  const body = { v: 1, app: "deng-defter", uid, name, at: new Date().toISOString(), docs: docs[0].map((kk, i) => ({ key: kk, data: docs[1][i] })) };
  const fname = `deng-defter-${(name || uid).replace(/[^\p{L}\p{N}]+/gu, "-")}-${new Date().toISOString().slice(0, 10)}.json`;
  const file = new File([JSON.stringify(body)], fname, { type: "application/json" });
  try {
    if (navigator.canShare && navigator.canShare({ files: [file] })) { await navigator.share({ files: [file], title: "Deng Defter" }); refreshSync("✓ Pel hat parvekirin · Dosya paylaşıldı"); return; }
  } catch (e) { if (e && e.name === "AbortError") return; }
  const a = el("a"); a.href = URL.createObjectURL(file); a.download = fname; document.body.append(a); a.click(); a.remove();
  refreshSync("✓ Pel hat daxistin; bi WhatsAppê bişîne · Dosya indi; WhatsApp'tan gönder");
};
