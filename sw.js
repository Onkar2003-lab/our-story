// Opens the encrypted files on her phone, once the right password has been typed.
const BUILD = "bb418722a1b8"; // changes on every build, so phones pick up updates
const SCOPE = new URL(self.registration.scope);

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));

function savedKey() {
  return new Promise((resolve) => {
    const open = indexedDB.open("lock", 1);
    open.onupgradeneeded = () => open.result.createObjectStore("keys");
    open.onerror = () => resolve(null);
    open.onsuccess = () => {
      const read = open.result.transaction("keys").objectStore("keys").get("key");
      // anything that is not saved bytes (nothing, or an old style key) counts as locked
      read.onsuccess = () => crypto.subtle.importKey("raw", read.result, "AES-GCM", false, ["decrypt"])
        .then(resolve, () => resolve(null));
      read.onerror = () => resolve(null);
    };
  });
}

// A file's name changes whenever it is rebuilt, so a saved copy never goes stale.
// Only the encrypted copy is saved. The list is always fetched fresh.
async function download(file) {
  const url = new URL("vault/" + file, SCOPE).href;
  if (file === "index") return fetch(url, { cache: "no-cache" });
  const box = await caches.open("vault").catch(() => null);
  const kept = box && await box.match(url);
  if (kept) return kept;
  const response = await fetch(url);
  // a full or blocked store must not stop the picture from showing
  if (box && response.ok) await box.put(url, response.clone()).catch(() => {});
  return response;
}

// fetch everything quietly in the background, so pages open without waiting
async function warm(key) {
  const files = Object.values(await list(key)).map((entry) => entry.file);
  const box = await caches.open("vault");
  for (const saved of await box.keys()) {
    if (!files.includes(saved.url.split("/").pop())) await box.delete(saved); // left over from an old build
  }
  const next = async () => {
    while (files.length) await download(files.pop()).catch(() => {});
  };
  await Promise.all([next(), next(), next()]);
}

async function open(file, key) {
  const response = await download(file);
  if (!response.ok) throw new Error("missing file");
  const data = new Uint8Array(await response.arrayBuffer());
  return crypto.subtle.decrypt({ name: "AES-GCM", iv: data.slice(0, 12) }, key, data.slice(12));
}

let cached = null; // the decrypted list of files
const opened = new Map(); // keeps audio from being decrypted again for every small request

async function list(key) {
  if (!cached) cached = JSON.parse(new TextDecoder().decode(await open("index", key)));
  return cached;
}

// after an update the file names change, so forget the old list and read the new one
function forget() {
  cached = null;
  opened.clear();
}

async function unlocked(request, name, key) {
  const entry = (await list(key))[name];
  if (!entry) return fetch(request);
  if (!opened.has(name)) opened.set(name, await open(entry.file, key));
  const body = opened.get(name);
  if (!entry.type.startsWith("audio")) opened.delete(name);
  const headers = { "Content-Type": entry.type, "Cache-Control": "no-store", "Accept-Ranges": "bytes" };

  // iPhones ask for audio a piece at a time
  const range = /bytes=(\d+)-(\d*)/.exec(request.headers.get("range") || "");
  if (range) {
    const start = Number(range[1]);
    const end = Math.min(range[2] ? Number(range[2]) : body.byteLength - 1, body.byteLength - 1);
    headers["Content-Range"] = `bytes ${start}-${end}/${body.byteLength}`;
    headers["Content-Length"] = String(end - start + 1);
    return new Response(body.slice(start, end + 1), { status: 206, headers });
  }
  headers["Content-Length"] = String(body.byteLength);
  return new Response(body, { headers });
}

async function serve(request, name) {
  const key = await savedKey();
  if (!key) return fetch(request);
  if (name === "index.html") forget(); // every fresh opening reads the newest list
  try {
    return await unlocked(request, name, key);
  } catch {
    forget();
    try {
      return await unlocked(request, name, key); // one retry with the new list
    } catch {
      return fetch(request); // wrong or old key: show the password screen
    }
  }
}

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== "GET" || url.origin !== SCOPE.origin || !url.pathname.startsWith(SCOPE.pathname)) return;
  const name = decodeURIComponent(url.pathname.slice(SCOPE.pathname.length)) || "index.html";
  if (name.startsWith("vault/") || name === "sw.js" || name === "salt.txt") return;
  const answer = serve(event.request, name);
  event.respondWith(answer);
  if (name === "index.html") {
    event.waitUntil(answer.then(savedKey).then((key) => key && warm(key)).catch(() => {}));
  }
});
