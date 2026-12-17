// Dispensa · server delle notifiche (Cloudflare Worker)
//
// Riceve dalla web app l'elenco delle scadenze e, all'orario giusto,
// manda una notifica push all'iPhone. Nessuna chiave da configurare:
// le chiavi per firmare le notifiche vengono create al primo avvio.
//
// Serve:
//  - un archivio KV collegato con il nome DATA
//  - un'attivazione programmata (cron) ogni 15 minuti: */15 * * * *

const APP_ORIGIN = 'https://libertinibaglio.github.io';
const SUBJECT = 'https://libertinibaglio.github.io/dispensa/';

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const cors = {
      'Access-Control-Allow-Origin': APP_ORIGIN,
      'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
      'Access-Control-Max-Age': '86400',
    };
    const json = (o, status = 200) =>
      new Response(JSON.stringify(o), { status, headers: { ...cors, 'Content-Type': 'application/json' } });

    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
    try {
      if (!env.DATA) return json({ ok: false, error: 'Archivio KV non collegato: aggiungi il collegamento DATA.' }, 500);

      if (url.pathname === '/' || url.pathname === '') {
        const k = await vapidKeys(env);
        return json({ ok: true, app: 'dispensa', ready: !!k.publicKey });
      }

      if (url.pathname === '/vapid') {
        const k = await vapidKeys(env);
        return json({ publicKey: k.publicKey });
      }

      if (url.pathname === '/sync' && req.method === 'POST') {
        const b = await req.json();
        if (!validSub(b.subscription)) return json({ ok: false, error: 'iscrizione non valida' }, 400);
        const items = (Array.isArray(b.items) ? b.items : []).slice(0, 500)
          .map(i => ({
            id: String(i.id || '').slice(0, 60),
            title: String(i.title || '').slice(0, 120),
            body: String(i.body || '').slice(0, 240),
            at: Number(i.at),
          }))
          .filter(i => i.id && i.at > 0);
        const key = 'u:' + await hash(b.subscription.endpoint);
        const old = await env.DATA.get(key, 'json');
        const sent = {};
        for (const i of items) if (old?.sent?.[i.id + '@' + i.at]) sent[i.id + '@' + i.at] = 1;
        await env.DATA.put(key, JSON.stringify({ sub: b.subscription, items, sent, updated: Date.now() }));
        return json({ ok: true, count: items.length });
      }

      if (url.pathname === '/test' && req.method === 'POST') {
        const b = await req.json();
        if (!validSub(b.subscription)) return json({ ok: false, error: 'iscrizione non valida' }, 400);
        const r = await sendPush(env, b.subscription, {
          title: 'Dispensa',
          body: 'Le notifiche funzionano: ti avviserò prima che i prodotti scadano.',
        });
        return json(r);
      }

      return json({ ok: false, error: 'non trovato' }, 404);
    } catch (e) {
      return json({ ok: false, error: String((e && e.message) || e) }, 500);
    }
  },

  async scheduled(event, env, ctx) {
    ctx.waitUntil(runDue(env));
  },
};

// ---------- Invio delle notifiche in scadenza ----------

async function runDue(env) {
  const now = Date.now();
  let cursor;
  do {
    const page = await env.DATA.list({ prefix: 'u:', cursor });
    for (const { name } of page.keys) {
      const rec = await env.DATA.get(name, 'json');
      if (!rec) continue;
      // Avvisi arrivati a scadenza e non ancora mandati (ignora quelli vecchi di oltre 36 ore).
      const due = rec.items.filter(i => i.at <= now && i.at > now - 36 * 3600e3 && !rec.sent[i.id + '@' + i.at]);
      const items = rec.items.filter(i => i.at > now - 3 * 86400e3);
      let changed = items.length !== rec.items.length;
      if (due.length) {
        const payload = due.length === 1
          ? { title: due[0].title, body: due[0].body }
          : { title: `${due.length} prodotti in scadenza`, body: due.slice(0, 6).map(i => i.title).join('\n') };
        const r = await sendPush(env, rec.sub, payload);
        if (r.status === 404 || r.status === 410) { await env.DATA.delete(name); continue; } // iscrizione scaduta
        if (r.ok) { for (const i of due) rec.sent[i.id + '@' + i.at] = 1; changed = true; }
      }
      if (changed) {
        rec.items = items;
        for (const k of Object.keys(rec.sent)) if (!items.some(i => i.id + '@' + i.at === k)) delete rec.sent[k];
        await env.DATA.put(name, JSON.stringify(rec));
      }
    }
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor);
}

// ---------- Web Push (RFC 8291 + VAPID RFC 8292) ----------

export async function sendPush(env, sub, payload, keys) {
  keys = keys || await vapidKeys(env);
  const body = await encrypt(sub, new TextEncoder().encode(JSON.stringify(payload)));
  const jwt = await vapidJWT(keys, new URL(sub.endpoint).origin);
  const r = await fetch(sub.endpoint, {
    method: 'POST',
    headers: {
      TTL: '86400',
      Urgency: 'high',
      'Content-Encoding': 'aes128gcm',
      'Content-Type': 'application/octet-stream',
      Authorization: `vapid t=${jwt}, k=${keys.publicKey}`,
    },
    body,
  });
  return { ok: r.status >= 200 && r.status < 300, status: r.status };
}

export async function vapidKeys(env) {
  let k = await env.DATA.get('vapid', 'json');
  if (k) return k;
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  k = {
    publicKey: b64u(await crypto.subtle.exportKey('raw', pair.publicKey)),
    privateJwk: await crypto.subtle.exportKey('jwk', pair.privateKey),
  };
  await env.DATA.put('vapid', JSON.stringify(k));
  return k;
}

export async function vapidJWT(keys, aud) {
  const enc = new TextEncoder();
  const head = b64u(enc.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const claims = b64u(enc.encode(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: SUBJECT })));
  const key = await crypto.subtle.importKey('jwk', keys.privateJwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(head + '.' + claims));
  return head + '.' + claims + '.' + b64u(sig);
}

export async function encrypt(sub, plaintext) {
  const enc = new TextEncoder();
  const uaPublic = ub64u(sub.keys.p256dh);
  const auth = ub64u(sub.keys.auth);
  const as = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const asPublic = new Uint8Array(await crypto.subtle.exportKey('raw', as.publicKey));
  const uaKey = await crypto.subtle.importKey('raw', uaPublic, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const ecdh = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: uaKey }, as.privateKey, 256));
  const ikm = await hkdf(auth, ecdh, concat(enc.encode('WebPush: info\0'), uaPublic, asPublic), 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(salt, ikm, enc.encode('Content-Encoding: aes128gcm\0'), 16);
  const nonce = await hkdf(salt, ikm, enc.encode('Content-Encoding: nonce\0'), 12);
  const aes = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, aes, concat(plaintext, new Uint8Array([2]))));
  const header = new Uint8Array(16 + 4 + 1 + asPublic.length);
  header.set(salt, 0);
  new DataView(header.buffer).setUint32(16, 4096);
  header[20] = asPublic.length;
  header.set(asPublic, 21);
  return concat(header, ct);
}

// ---------- Utilità ----------

async function hkdf(salt, ikm, info, len) {
  const k = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, k, len * 8));
}
function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
async function hash(s) {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)));
  return [...d.slice(0, 16)].map(x => x.toString(16).padStart(2, '0')).join('');
}
function validSub(s) {
  return s && typeof s.endpoint === 'string' && s.endpoint.startsWith('https://') && s.keys && s.keys.p256dh && s.keys.auth;
}
function b64u(buf) {
  const b = new Uint8Array(buf);
  let s = '';
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function ub64u(str) {
  str = str.replace(/-/g, '+').replace(/_/g, '/');
  while (str.length % 4) str += '=';
  const s = atob(str);
  const b = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i);
  return b;
}
