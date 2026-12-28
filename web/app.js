// The Participant page: sign-in, enrolling and leaving, the open round and the
// anonymous submission. All cryptography runs in the Go WebAssembly module
// (globalThis.anonfb); this file makes the requests and drives the page. It
// writes nothing to localStorage or IndexedDB.
"use strict";

(() => {
  const oidc = OIDC("apocm-participant");
  const API = {
    enroll: "/api/enroll/v1/me",
    key: "/api/enroll/v1/me/key",
    open: "/api/rounds/v1/rounds/open",
    submit: (rid) => `/api/submit/v1/rounds/${encodeURIComponent(rid)}/feedback`,
  };
  // What the services' error codes mean to a Participant.
  const MESSAGES = {
    round_open: "You cannot enroll or leave while a round is open. Come back after it closes.",
    round_not_open: "The round is not open any more.",
    forbidden: "This account may not take part in feedback rounds. Ask your administrator.",
    invalid_header: "The item names another round or round key.",
    invalid_size: "The item has the wrong size.",
  };
  const MAX = 2047;
  const $ = (id) => document.getElementById(id);

  let roundText = null; // the open round, as round-service sent it
  let pending = null; // a prepared item, until the server has it

  // show reveals one section, or none, and sets the status line.
  function show(section, status = "") {
    for (const s of ["signed-out", "enroll", "leave", "write", "sent", "retry"]) $(s).hidden = s !== section;
    $("status").textContent = status;
    $("sign-out").hidden = !oidc.signedIn();
  }

  // loadModule starts the WebAssembly module, which sets globalThis.anonfb.
  async function loadModule() {
    const go = new Go();
    const { instance } = await WebAssembly.instantiateStreaming(fetch("app.wasm"), go.importObject);
    go.run(instance);
  }

  // problem turns a failed answer into a sentence.
  async function problem(resp) {
    let code = "";
    try {
      code = (await resp.json()).code || "";
    } catch {
      // not JSON: the status says enough
    }
    if (resp.status === 403) code = "forbidden";
    return MESSAGES[code] || `The server answered ${resp.status}${code ? ` (${code})` : ""}.`;
  }

  // load fetches the key and the open round, always both, and shows what the
  // Participant can do next.
  async function load() {
    show(null, "Fetching your key and the open round…");
    const [key, round] = await Promise.all([oidc.authed(API.key), oidc.authed(API.open)]);
    if (key.status === 404) {
      if (round.ok) show(null, MESSAGES.round_open);
      else show("enroll");
      return;
    }
    if (!key.ok) throw new Error(await problem(key));
    const held = anonfb.holdKey(await key.text());
    if (held.error) throw new Error(held.error);
    if (round.status === 404) {
      show("leave", "You are enrolled. No round is open now.");
      return;
    }
    if (!round.ok) throw new Error(await problem(round));
    roundText = await round.text();
    const check = anonfb.checkRound(roundText);
    if (check.error) {
      show(null, check.error);
      return;
    }
    $("closes-at").textContent = new Date(JSON.parse(roundText).closes_at).toLocaleString();
    $("ring-size").textContent = String(check.ringSize);
    $("fingerprint").textContent = check.fingerprint;
    show("write");
  }

  // enroll asks enrollment-service for a key pair.
  async function enroll() {
    show(null, "Enrolling…");
    const resp = await oidc.authed(API.enroll, { method: "POST" });
    if (resp.status !== 201) {
      show("enroll", await problem(resp));
      return;
    }
    await load();
  }

  // leave deletes the key pair, after the Participant confirms it.
  async function leave() {
    if (!confirm("Delete your signing key and leave?")) return;
    show(null, "Leaving…");
    const resp = await oidc.authed(API.enroll, { method: "DELETE" });
    if (resp.status !== 204) {
      show("leave", await problem(resp));
      return;
    }
    anonfb.forgetKey();
    show("enroll", "You left. Your signing key is deleted.");
  }

  // send prepares the item in the module and posts it.
  async function send() {
    const out = anonfb.prepareSubmission(roundText, $("message").value);
    if (out.error) {
      $("status").textContent = out.error;
      return;
    }
    $("message").value = "";
    count();
    pending = out;
    await post();
  }

  // post sends the pending item with no token and no cookie, then checks the
  // receipt in the answer against the one computed here. If the server cannot
  // be reached or fails, the item stays ready to be sent again.
  async function post() {
    show(null, "Sending…");
    let resp;
    try {
      resp = await fetch(API.submit(JSON.parse(roundText).rid), {
        method: "POST",
        credentials: "omit",
        cache: "no-store",
        headers: { "Content-Type": "application/json" },
        body: pending.request,
      });
    } catch {
      show("retry", "The server could not be reached.");
      return;
    }
    if (resp.status >= 500) {
      show("retry", await problem(resp));
      return;
    }
    const answer = resp.status === 202 || resp.status === 409 ? await resp.clone().json() : {};
    if (answer.code === "duplicate") {
      // An earlier try got through, but its answer was lost.
      sent(true);
      return;
    }
    if (resp.status !== 202) {
      pending = null;
      show(null, await problem(resp));
      return;
    }
    sent(answer.receipt === pending.receipt);
  }

  // sent shows the receipt of the pending item, which the server now has.
  function sent(matches) {
    $("receipt").textContent = pending.receiptHex;
    $("receipt-warning").hidden = matches;
    pending = null;
    show("sent");
  }

  // count shows how much of the message is left, and whether it can be sent.
  function count() {
    const text = $("message").value;
    const ascii = /^[\x20-\x7e\n]*$/.test(text);
    $("count").textContent = ascii
      ? `${text.length} / ${MAX}`
      : "Only printable ASCII characters and line breaks can be sent.";
    $("send").disabled = !ascii || text.length === 0;
  }

  // run calls an action and shows its failure in the status line. After the end
  // of the session it also offers to sign in again.
  const run = (action) => () =>
    action().catch((err) => {
      if (oidc.signedIn()) $("status").textContent = err.message;
      else show("signed-out", err.message);
      console.error(err);
    });

  async function main() {
    $("sign-in").addEventListener("click", run(oidc.signIn));
    $("sign-out").addEventListener("click", oidc.signOut);
    $("enroll-button").addEventListener("click", run(enroll));
    $("leave-button").addEventListener("click", run(leave));
    $("feedback-form").addEventListener("submit", (event) => {
      event.preventDefault();
      run(send)();
    });
    $("again").addEventListener("click", run(load));
    $("retry-button").addEventListener("click", run(post));
    $("message").addEventListener("input", count);
    count();
    await loadModule();
    if (!(await oidc.finish())) {
      show("signed-out");
      return;
    }
    await load();
  }

  run(main)();
})();
