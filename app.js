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
async function saveKimlik() {
  await write("kimlik", `kimlik/${uid}`, "set", { name, code: myCode(), sign, link: (await kvGet("pid")) || "", hide: !!(await kvGet("hide")), at: new Date().toISOString() });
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
  { const z = await kvGet("ziman"); if (!z || !z.f) { showOnboard(() => afterUnlock(true), z); return; } }
  if (await pushAskDue()) { showPushAsk(() => afterUnlock(true)); return; }
  await applyZiman(); askNivisKey(); askAdminKey();
  if (!name) { showWho(); return; }
  sign = (await kvGet("sign")) || "";
  const me = await findMe();
  if (me) { imported = await importHistory(me); if (!sign && me.s) { sign = me.s; await kvSet("sign", sign); } }
  // a volunteer from before 21.11 has no picture yet: give one (shown on top, can be changed) and tell Claude
  if (!sign) { sign = SIGNS[Math.floor(Math.random() * SIGNS.length)][0]; await kvSet("sign", sign); await saveKimlik(); }
  else if (imported) await saveKimlik();
  seenToday();
  showTasks(); download();
  loadDurum().then((ch) => { if (ch && !openId) showTasks(); });
}
// one small record a day says the app was opened, so a reminder never goes to someone who was just here
async function seenToday() {
  const day = new Date().toISOString().slice(0, 10);
  if ((await kvGet("seen")) === day) return;
  await kvSet("seen", day); await write("seen", `seen/${uid}`, "set", { day, at: new Date().toISOString() });
}

// ---------- download everything once, so it opens offline ----------
async function download() {
  const mine = []; for (const t of index.tasks) if (t.file && !t.lock || (await kvGet("lock-" + t.lock))) mine.push(t); // 29.11: skip others' tests
  const files = mine.map((t) => t.file);
  let have = [];
  try { const c = await caches.open("defter-data"); have = (await c.keys()).map((r) => new URL(r.url).pathname.split("/").pop()); } catch (e) {}
  const need = files.filter((f) => !have.includes(f.split("/").pop()));
  const total = mine.reduce((a, t) => a + (t.size || 0), 0);
  if (!need.length) { doneDl(total); return; }
  $("dl").hidden = false;
  let got = 0, fail = 0;
  for (const t of mine) {
    if (!need.includes(t.file)) { got += t.size || 0; continue; }
    $("dlS").textContent = `${t.ku} · ${(got / 1e6).toFixed(1)} / ${(total / 1e6).toFixed(1)} MB`;
    try { const r = await fetch(t.file); if (!r.ok) throw 0; await r.arrayBuffer(); got += t.size || 0; } catch (e) { fail++; }
    $("dlBar").style.width = (100 * got / Math.max(1, total)) + "%";
  }
  if (fail) {
    $("dlT").textContent = "Hin kar nehatin daxistin · Bazı işler inmedi";
    $("dlS").textContent = "Dema înternet hebe, sepanê dîsa veke. · İnternet varken uygulamayı yeniden aç.";
    return;
  }
  // drop files of older versions
  try { const c = await caches.open("defter-data"); for (const r of await c.keys()) { const p = new URL(r.url).pathname; if (p.includes("/data/") && !p.endsWith("index.bin") && !files.some((f) => p.endsWith(f))) await c.delete(r); } } catch (e) {}
  doneDl(total);
}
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
    if (j && j.t) { const changed = JSON.stringify(j.t) !== JSON.stringify(durum && durum.t); durum = j; await kvSet("durum", j); return changed; }
  } catch (e) {}
  return false;
}
// ---------- 02.12 (ISTEK-01ARALIK 12–14, 24–27; PLAN c): language answers, places, per-person order ----------
let ziman = null, nivisOK = false, holdTimer = null;
const v2 = () => !!(durum && durum.v === 2);
// 05.12 (Resul): three questions on opening (understands / writes with the Kurdish alphabet / reads), a clearer page;
// old users who answered the two questions are asked again once, with their old answers already marked
function showOnboard(done, old) {
  for (const id of ["lock", "who", "claim", "dl", "install", "tasks", "bar"]) if ($(id)) $(id).hidden = true;
  const box = el("section", "card ob"), ans = {}; box.id = "onboard";
  if (old) { if (old.n) ans.n = old.n; if (old.x) ans.x = old.x; }
  const go = el("button", "primary big", "Berdewam · Devam"); go.type = "button";
  const ready = () => { go.disabled = !(ans.f && ans.x && ans.n); };
  const q = (k, i, ku, tr, help, opts) => {
    const w = el("div", "obq"), row = el("div", "obrow"), head = el("div", "obhead");
    head.append(el("span", "obn", String(i)), el("div"));
    head.lastChild.append(el("p", "obku", ku), el("p", "obtr", tr));
    w.append(head);
    if (help) w.append(el("p", "obhelp", help));
    for (const [v, l, t] of opts) {
      const b = el("button", "obb"); b.type = "button"; b.append(el("b", null, l), el("span", null, t));
      const on = () => { for (const x of row.children) { x.classList.toggle("on", x === b); x.setAttribute("aria-pressed", String(x === b)); } };
      b.setAttribute("aria-pressed", "false"); b.onclick = () => { ans[k] = v; on(); ready(); };
      if (ans[k] === v) setTimeout(on, 0);
      row.append(b);
    }
    w.append(row); return w;
  };
  const yn = [["E", "Erê", "Evet"], ["N", "Na", "Hayır"]];
  box.append(el("h2", "obtitle", "Sê pirs · Üç soru"),
    el("p", "obtr", "Li gorî bersivên te em karên guncav nîşan didin. · Cevaplarına göre sana uygun işleri gösteririz."),
    q("f", 1, "Tu Kurmancî fêm dikî?", "Kurmancî konuşulunca anlıyor musun?", null, [["E", "Erê", "Evet"], ["H", "Hinekî", "Biraz"], ["N", "Na", "Hayır"]]),
    q("x", 2, "Tu dikarî Kurmancî bi alfabeya kurdî binivîsî?", "Kurmancîyi Kürt alfabesiyle yazabiliyor musun?", "ç ş ê î û · x q w", yn),
    q("n", 3, "Tu dikarî nivîsa Kurmancî bixwînî?", "Kurmancî bir yazıyı okuyabiliyor musun?", null, yn),
    el("p", "obtr", "Bersiva rast ji me re girîng e. Kesê ku nikare binivîse jî bi guhdariyê gelek alîkariyê dike. · Doğru cevap bizim için önemli. Yazamayan da dinleyerek çok yardım eder."), go);
  ready();
  go.onclick = async () => { if (!(ans.f && ans.x && ans.n)) return; go.disabled = true; await saveZiman(ans.n, ans.x, ans.f); box.remove(); done(); };
  $("lock").parentNode.insertBefore(box, $("lock"));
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
async function saveZiman(n, x, f) {
  ziman = { n, x, f, at: new Date().toISOString() }; await kvSet("ziman", ziman);
  await tx("out", "readwrite", (s) => { s.put({ id: "ziman-" + Date.now().toString(36), uid, name, task: "ziman", path: "ziman/" + uid, op: "set", data: { n, x, f }, at: ziman.at, sent: 0 }); });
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
  if (k) try { for (const t of JSON.parse(await openFile("data/index-nivis.bin", k)).tasks) if (!index.tasks.some((x) => x.id === t.id)) index.tasks.push({ ...t, nk: 1 }); } catch (e) {}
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
function ensureChrome() {
  if ($("topbar")) return;
  const tb = el("div"); tb.id = "topbar";
  const av = el("button"); av.id = "avatar"; av.type = "button"; av.setAttribute("aria-label", "Profîl · Profil"); av.onclick = () => setTab("profil");
  const dot = el("span", null, "●"); dot.id = "syncdot"; dot.onclick = () => setTab("profil");
  const sb = el("button", null, "🔍"); sb.type = "button"; sb.id = "searchBtn"; sb.setAttribute("aria-label", "Lê bigere · Ara"); sb.onclick = openSearch;
  const gb = el("button", null, "💬"); gb.type = "button"; gb.id = "gorusBtn"; gb.setAttribute("aria-label", "Nêrîn · Görüş"); gb.onclick = () => openGorus();
  tb.append(av, el("b", null, "Deng Defter"), sb, gb, dot);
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
  { const sz = await snoozedCard(); if (sz) box.append(sz); }
  if (await isAdminDev()) { const ab = el("button", null, "🛠 Rêveberî · Yönetim"); ab.type = "button"; ab.id = "adminBtn"; ab.onclick = adminView; box.append(ab); }
  // photo stays on this device only (never in a record)
  const pc = el("div", "card"), inp = el("input"); inp.type = "file"; inp.accept = "image/*"; inp.id = "photoIn";
  inp.onchange = () => { const f = inp.files[0]; if (!f) return; const r = new FileReader(); r.onload = async () => { const img = new Image(); img.onload = async () => { const c = document.createElement("canvas"), z = 160, m = Math.min(img.width, img.height); c.width = c.height = z; c.getContext("2d").drawImage(img, (img.width - m) / 2, (img.height - m) / 2, m, m, 0, 0, z, z); await kvSet("photo", c.toDataURL("image/jpeg", 0.8)); showTasks(); }; img.src = r.result; }; r.readAsDataURL(f); };
  const rm = el("button", null, "Wêneyê rake · Fotoğrafı kaldır"); rm.type = "button"; rm.onclick = async () => { await kvSet("photo", null); showTasks(); };
  pc.append(el("b", null, "Wêne · Fotoğraf"), el("p", "tr", "Tenê li ser vê cîhazê dimîne. · Yalnız bu cihazda kalır, kimseye gitmez."), inp, rm); box.append(pc);
  const dc = el("div", "card"), mb = (await kvGet("dlMB")) || 0;
  dc.append(el("b", null, "Cîhaz û dane · Cihaz ve veri"), el("p", "tr", `✓ ${mb.toFixed(1)} MB li ser vê cîhazê ye. · Bu cihazda; internetsiz de açılır.`));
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
  if (tab === "mal") { const b = await bilgiCard(); if (b) box.append(b); }
  if (tab === "deng") { const a = await bilgiArchive(); if (a) box.append(a); }
  // 21.11: a volunteer wrote "I understood nothing in this app": three steps for whoever has no point yet
  if (!sc.pts && tab === "mal") {
    const c = el("div", "card hint");
    c.append(el("b", null, "Ev sepan çawa dixebite? · Bu uygulama nasıl çalışır?"),
      el("p", null, "1. Karekî hilbijêre: yên sor herî girîng in. 2. Guhdarî bike û bersiv bide; rast an çewt tune ye. 3. Bersivên te xwe bi xwe diçin, bê înternet jî tên tomarkirin. Her bersiv 1 xal e."),
      el("p", "tr", "1. Bir iş seç: kırmızılar en önemlisi. 2. Dinle ve cevap ver; doğru ya da yanlış yok. 3. Cevapların kendiliğinden gider, internetsiz de kaydedilir. Her cevap 1 puan. Cevapların Kürtçe konuşan ve anlayan bir yapay zekâyı eğitiyor."));
    box.append(c);
  }
  // 20.11 (Resul): most important first; 21.11: finished tests sink to the bottom, faded, old tests under one button
  // 02.12 (c5): admin = this device's hash in index.admin AND the admin key from Resul's own link; the name decides nothing
  const myh = await h16(uid), admin = (index.admin || []).includes(myh) && !!(await kvGet("adminkey"));
  const rows = [], pins = (await kvGet("pin")) || [], snz = (await kvGet("snooze")) || {};
  if (!durum) durum = await kvGet("durum");
  for (const [i, t] of index.tasks.entries()) {
    if (t.old) continue; // 05.12: finished tests live in the old list
    if ((snz[t.id] || 0) > Date.now()) continue; // ISTEK 9: "not now" hides a task for 7 days
    if (t.lock && !(await kvGet("lock-" + t.lock))) continue; // a locked test: only on a device that has its key
    const { n = 0, tot = 0 } = sc.prog[t.id] || {};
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
function taskCard(r) { const c = taskCardRaw(r); if (c && c.dataset) c.dataset.tid = r.t.id; return c; }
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
async function openTask(t) {
  if (t.old) return; // 05.12: a finished test has no page any more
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
  }
  catch (e) { html = t.team ? "<p style='font:16px system-ui;padding:16px'>🔒 Ev kar tenê bi girêdana nû ya koma WhatsAppê vedibe: girêdanê ji komê veke. · Bu iş yalnız WhatsApp grubundaki yeni bağlantıyla açılır: bağlantıyı gruptan aç.</p>" : "<p style='font:16px system-ui;padding:16px'>Kar nehat vekirin. Dema înternet hebe dîsa biceribîne. · İş açılamadı; internet varken yeniden dene.</p>"; }
  openId = t.id; closeSubs();
  const pos = (await kvGet("pos-" + t.id)) || {};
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
async function teamPassword() {
  const ak = await kvGet("adminkey"); if (!ak || !index.teamAdmin) return null;
  const buf = Uint8Array.from(atob(index.teamAdmin), (c) => c.charCodeAt(0));
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: buf.slice(0, 12) }, await derive(ak), buf.slice(12));
  return (await new Response(new Blob([plain]).stream().pipeThrough(new DecompressionStream("gzip"))).text()).trim();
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
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches, cx = cv.getContext("2d"), W = (cv.width = innerWidth), H = (cv.height = innerHeight), P = [];
  const col = ["#f5c542", "#e4572e", "#29a36a", "#3c8dde", "#c04bd6"];
  if (still) { for (let i = 0; i < 40; i++) { cx.fillStyle = col[i % 5]; cx.fillText("✦", Math.random() * W, Math.random() * H * 0.6); } return; }
  for (let b = 0; b < 5; b++) { const x = W * (0.15 + 0.7 * Math.random()), y = H * (0.15 + 0.3 * Math.random()), c = col[b];
    for (let i = 0; i < 40; i++) { const a = Math.random() * 6.283, v = 1 + Math.random() * 3.5; P.push({ x, y, vx: Math.cos(a) * v, vy: Math.sin(a) * v, c, d: b * 12 }); } }
  const t0 = performance.now();
  (function fr(now) { const k = now - t0; cx.clearRect(0, 0, W, H);
    for (const q of P) { if (k / 16 < q.d) continue; q.x += q.vx; q.y += q.vy; q.vy += 0.05; cx.globalAlpha = Math.max(0, 1 - k / 2500); cx.fillStyle = q.c; cx.fillRect(q.x, q.y, 3, 3); }
    if (k < 2500 && document.body.contains(cv)) requestAnimationFrame(fr); else cx.clearRect(0, 0, W, H); })(t0);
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
  $("sync").textContent = msg || (wait
    ? `⏳ ${wait} li benda şandinê · gönderilmeyi bekliyor${navigator.onLine ? "" : " (bê înternet · internet yok)"}`
    : all.length ? "✓ Hemû hatin şandin · Hepsi gönderildi" : "Hîn tiştek tune · Henüz bir şey yok");
  $("sendNow").disabled = !wait || !navigator.onLine || !(index && index.endpoint);
  const d = $("syncdot"); if (d) { d.textContent = wait ? "● " + wait : "●"; d.style.color = wait ? "var(--warn)" : "var(--ok)"; d.title = $("sync").textContent; }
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
