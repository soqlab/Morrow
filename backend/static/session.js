(() => {
  "use strict";
  /* The signed-in session, for every page of this server (/ui/session.js).

     Nothing that can sign anybody in is kept where a script can read it later. The refresh token
     lives in a cookie the server sets with HttpOnly, so no script sees it at all. The access token
     lives in this file's memory, for as long as the page is open, and nowhere else: not in
     localStorage, not in sessionStorage. A page that is loaded again asks the server for a new one
     (POST /auth/refresh, answered from the cookie).

     Requests made here carry X-Morrow-Session: cookie. That header is how the server knows the
     caller is one of its own pages: a sign-in answered to it puts the refresh token in the cookie
     and leaves it out of the JSON, and /auth/refresh and /auth/logout read the cookie. A page that
     signs somebody in itself sends the same header (MorrowSession.headers) and hands the answer to
     adopt().

       MorrowSession.headers            -> { "X-Morrow-Session": "cookie" }, for a sign-in request
       MorrowSession.token()            -> Promise<string>  the access token: the one in memory, else
                                           one cookie refresh; "" when nobody is signed in
       MorrowSession.renew()            -> Promise<string>  after a 401: forget the token, refresh once
       MorrowSession.fetch(path, init)  -> Promise<Response> fetch with Authorization added, repeated
                                           once with a new token after a 401; a 401 when signed out
       MorrowSession.adopt(answer)      -> Promise<boolean> take over the answer of a sign-in
       MorrowSession.signOut()          -> Promise<boolean> end the session here and on the server
       MorrowSession.claims()           -> the access token's payload, or null
       MorrowSession.onChange(fn)       -> fn({ signedIn }) when another tab signs in or out

     One key is kept in localStorage, morrow_session, and it is not a secret: it only says that this
     browser has a session cookie, which a script cannot see for itself. Without it a signed-out
     visitor's page never asks for a refresh. Its value changes with every sign-in and it is removed
     on sign-out, and the browser tells every other open tab when that happens: a tab that hears it
     drops the token it holds, so signing out in one tab signs out all of them at once, and a
     sign-in as another account is picked up by the next request.

     Before the cookie, the console kept both tokens in localStorage (morrow_token, morrow_refresh).
     The first page loaded after the upgrade sends the refresh token it finds there to the server
     once, which answers with the cookie, and removes both keys: nobody is signed out by the move.
     No third-party requests. */

  const HEADERS = Object.freeze({ "X-Morrow-Session": "cookie" });
  const MARK = "morrow_session";
  const OLD_ACCESS = "morrow_token";
  const OLD_REFRESH = "morrow_refresh";

  let access = "";        // the access token: here, and nowhere else
  let refreshing = null;  // the refresh in flight, shared by everything that asks meanwhile
  let started = null;     // the one-time move of a session from before the cookie
  let ended = false;      // the server said there is no session; don't ask again on this page
  const listeners = new Set();

  const local = {
    /* undefined when the browser blocks storage, which is not the same as "no such key". */
    get(key) { try { return localStorage.getItem(key); } catch { return undefined; } },
    set(key, value) { try { localStorage.setItem(key, value); } catch { /* storage blocked: memory only */ } },
    del(key) { try { localStorage.removeItem(key); } catch { /* ignore */ } }
  };

  function decode(jwt) {
    try {
      const part = String(jwt || "").split(".")[1];
      if (!part) return null;
      const text = atob(part.replace(/-/g, "+").replace(/_/g, "/"));
      return JSON.parse(decodeURIComponent(text.split("").map(c => "%" + c.charCodeAt(0).toString(16).padStart(2, "0")).join("")));
    } catch { return null; }
  }
  /* Good for at least five more seconds. A token that cannot be read here, or that names no expiry,
     is left for the server to judge. */
  function usable(jwt) {
    if (!jwt) return false;
    const payload = decode(jwt);
    return !payload || !payload.exp || payload.exp * 1000 > Date.now() + 5000;
  }

  /* Whether this browser may hold a session cookie: true, false, or undefined when storage is blocked. */
  function marked() {
    const value = local.get(MARK);
    return value === undefined ? undefined : !!value;
  }
  function mark() {
    let nonce = "";
    try { nonce = Array.from(crypto.getRandomValues(new Uint8Array(6)), b => b.toString(16).padStart(2, "0")).join(""); } catch { nonce = String(Math.random()).slice(2); }
    local.set(MARK, `${Date.now()}-${nonce}`);
  }
  function unmark() { local.del(MARK); }

  async function post(path, body) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 20000);
    try {
      const res = await fetch(path, { method: "POST", headers: { ...HEADERS, Accept: "application/json", "Content-Type": "application/json" },
        body: JSON.stringify(body), signal: controller.signal, cache: "no-store", credentials: "same-origin", referrerPolicy: "no-referrer" });
      let data = null;
      try { data = await res.json(); } catch { data = null; }
      return { ok: res.ok, status: res.status, data };
    } catch {
      return { ok: false, status: 0, data: null };
    } finally { clearTimeout(timer); }
  }
  /* The server did not answer the question: no network, too many requests, or its own failure.
     Whatever session there is, is still there. */
  const undecided = r => r.status === 0 || r.status === 429 || r.status >= 500;

  /* A session from before the cookie. Runs once per page; every other call waits for it. */
  function start() {
    if (!started) started = (async () => {
      const oldRefresh = local.get(OLD_REFRESH), oldAccess = local.get(OLD_ACCESS);
      if (!oldRefresh && !oldAccess) return;
      if (oldRefresh) {
        const r = await post("/auth/refresh", { refresh_token: oldRefresh });
        if (undecided(r)) {
          // Try again on the next page load; meanwhile this page works with the token it found.
          if (usable(oldAccess)) access = oldAccess;
          return;
        }
        if (r.ok && r.data && r.data.access_token) { access = r.data.access_token; ended = false; mark(); }
      } else if (usable(oldAccess)) {
        // A token that came without a refresh token (pasted, or from another identity provider):
        // there is nothing to put in a cookie, so it serves this page and is gone with it.
        access = oldAccess;
      }
      local.del(OLD_ACCESS);
      local.del(OLD_REFRESH);
    })();
    return started;
  }

  function renew() {
    if (!refreshing) refreshing = (async () => {
      try {
        await start();
        access = "";
        if (ended || marked() === false) return "";
        const r = await post("/auth/refresh", {});
        if (r.ok && r.data && r.data.access_token) {
          access = r.data.access_token;
          if (!marked()) mark();
          return access;
        }
        if (!undecided(r)) { ended = true; unmark(); }
        return "";
      } finally { refreshing = null; }
    })();
    return refreshing;
  }

  async function token() {
    await start();
    if (refreshing) return refreshing;
    return usable(access) ? access : renew();
  }

  async function request(input, init = {}) {
    const send = bearer => fetch(input, { cache: "no-store", credentials: "same-origin", ...init,
      headers: { ...(init.headers || {}), Authorization: "Bearer " + bearer } });
    let bearer = await token();
    if (!bearer) return new Response(null, { status: 401, statusText: "Not signed in" });
    const res = await send(bearer);
    if (res.status !== 401) return res;
    // The token may have been cut off (a sign-out on another device, a change of role): one new one.
    if (access === bearer) access = "";
    bearer = await token();
    return bearer ? send(bearer) : res;
  }

  /* The answer of a sign-in: { access_token, ... }. The server has already set the cookie for a
     request that carried MorrowSession.headers. An answer that still has a refresh token in it came
     from a request that did not; it is sent to the server once, which moves it into the cookie. */
  async function adopt(answer) {
    if (!answer || typeof answer.access_token !== "string" || !answer.access_token) return false;
    await start();
    access = answer.access_token;
    ended = false;
    if (typeof answer.refresh_token === "string" && answer.refresh_token) {
      const r = await post("/auth/refresh", { refresh_token: answer.refresh_token });
      if (r.ok && r.data && r.data.access_token) access = r.data.access_token;
    }
    mark();
    return true;
  }

  /* False when the server could not be asked: the session is then still there, and so is the mark. */
  async function signOut() {
    await start();
    const r = await post("/auth/logout", {});
    access = "";
    if (undecided(r)) return false;
    ended = true;
    unmark();
    return true;
  }

  function claims() { return access ? decode(access) : null; }
  function onChange(fn) { listeners.add(fn); return () => listeners.delete(fn); }

  /* Another tab signed in or out (or cleared this site's storage). */
  window.addEventListener("storage", event => {
    if (event.key !== MARK && event.key !== null) return;
    access = "";
    const signedIn = marked() !== false;
    ended = !signedIn;
    listeners.forEach(fn => { try { fn({ signedIn }); } catch { /* a listener's own problem */ } });
  });

  window.MorrowSession = Object.freeze({ headers: HEADERS, token, renew, fetch: request, adopt, signOut, claims, onChange });
})();
