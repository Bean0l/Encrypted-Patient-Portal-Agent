// Riverbend chat page. Talks only to our own server (web/app.py).
//
// Safety rules for this file:
//  - Never send a patient ID. Only email, password, and questions go to the server.
//  - Never store anything in the browser. The login lives in an HttpOnly cookie
//    that this script can't even read.
//  - Bot replies are untrusted text (a record could contain HTML). Build the page
//    with textContent only; never parse a reply as HTML.
"use strict";

const $ = (id) => document.getElementById(id);

// ---------- talking to the server ----------

async function api(path, body) {
  const opts = { method: body === undefined ? "GET" : "POST", headers: {} };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  let res;
  try {
    res = await fetch(path, opts);
  } catch {
    return { ok: false, status: 0, data: { error: "Can't reach the server. Is web/app.py running?" } };
  }
  let data = {};
  try { data = await res.json(); } catch { /* empty or not JSON */ }
  return { ok: res.ok, status: res.status, data };
}

// ---------- screens ----------

function showLogin(message) {
  $("chat-screen").hidden = true;
  $("login-screen").hidden = false;
  resetThread();
  $("password").value = "";
  const err = $("login-error");
  err.textContent = message || "";
  err.hidden = !message;
  ($("email").value ? $("password") : $("email")).focus();
}

function showChat(me) {
  const who = $("who");
  who.textContent = "Logged in as ";
  const strong = document.createElement("strong");
  strong.textContent = `${me.name} (${me.patient_id})`;
  who.appendChild(strong);
  $("login-screen").hidden = true;
  $("chat-screen").hidden = false;
  $("question").focus();
}

// ---------- chat thread ----------

let introNode = null;

function resetThread() {
  const thread = $("thread");
  if (!introNode) introNode = thread.querySelector(".intro");
  thread.replaceChildren(introNode);
}

function addMessage(who, text, extraClass) {
  const li = document.createElement("li");
  li.className = `msg ${who}${extraClass ? " " + extraClass : ""}`;
  const bubble = document.createElement("div");
  bubble.className = "bubble";
  if (who === "bot") renderReply(bubble, text);
  else bubble.textContent = text;
  li.appendChild(bubble);
  $("thread").appendChild(li);
  li.scrollIntoView({ block: "end", behavior: "smooth" });
  return li;
}

// A tiny, safe formatter for the bot's replies: paragraphs, "- " bullet lists,
// and **bold**. Every piece of text goes in with textContent, so nothing in a
// reply can become HTML.
function renderReply(container, text) {
  container.style.whiteSpace = "normal";
  let list = null;
  for (const raw of String(text).split("\n")) {
    const line = raw.trimEnd();
    const bullet = line.match(/^\s*(?:[-*•]|\d+\.)\s+(.*)$/);
    if (bullet) {
      if (!list) { list = document.createElement("ul"); container.appendChild(list); }
      const li = document.createElement("li");
      addInline(li, bullet[1]);
      list.appendChild(li);
    } else if (line.trim() === "") {
      list = null;
    } else {
      list = null;
      const p = document.createElement("p");
      addInline(p, line.replace(/^#+\s*/, ""));
      container.appendChild(p);
    }
  }
}

function addInline(el, text) {
  text.split(/(\*\*[^*]+\*\*)/g).forEach((part) => {
    if (!part) return;
    if (part.startsWith("**") && part.endsWith("**") && part.length > 4) {
      const b = document.createElement("strong");
      b.textContent = part.slice(2, -2);
      el.appendChild(b);
    } else {
      el.appendChild(document.createTextNode(part));
    }
  });
}

function thinkingBubble() {
  const li = document.createElement("li");
  li.className = "msg bot thinking";
  const bubble = document.createElement("div");
  bubble.className = "bubble";
  const label = document.createElement("span");
  label.className = "dots";
  label.textContent = "Thinking";
  const timer = document.createElement("span");
  bubble.append(label, timer);
  li.appendChild(bubble);
  $("thread").appendChild(li);
  li.scrollIntoView({ block: "end", behavior: "smooth" });

  const started = Date.now();
  const tick = setInterval(() => {
    const s = Math.round((Date.now() - started) / 1000);
    if (s >= 5) timer.textContent = ` (${s}s${s >= 15 ? ", the first answer can take a bit" : ""})`;
  }, 1000);
  return { remove() { clearInterval(tick); li.remove(); } };
}

// ---------- actions ----------

async function onLogin(event) {
  event.preventDefault();
  const email = $("email").value.trim();
  const password = $("password").value;
  const err = $("login-error");
  if (!email || !password) {
    err.textContent = "Enter your email and password.";
    err.hidden = false;
    return;
  }
  const button = $("login-button");
  button.disabled = true;
  button.textContent = "Logging in…";
  err.hidden = true;
  const res = await api("/api/login", { email, password });
  button.disabled = false;
  button.textContent = "Log in";
  $("password").value = "";
  if (res.ok) {
    showChat(res.data);
  } else {
    err.textContent = res.data.error || "Login failed. Please try again.";
    err.hidden = false;
    $("password").focus();
  }
}

let busy = false;

async function onAsk(event) {
  event.preventDefault();
  const box = $("question");
  const question = box.value.trim();
  if (!question || busy) return;

  busy = true;
  $("send-button").disabled = true;
  box.value = "";
  autoGrow();
  addMessage("me", question);
  const thinking = thinkingBubble();

  const res = await api("/api/ask", { question });
  thinking.remove();
  busy = false;
  $("send-button").disabled = false;

  if (res.status === 401) {
    showLogin(res.data.error || "Please log in again.");
    return;
  }
  if (res.ok) addMessage("bot", res.data.reply);
  else addMessage("bot", res.data.error || "Sorry, something went wrong. Please try again.", "error");
  box.focus();
}

async function onLogout() {
  await api("/api/logout", {});
  showLogin();
}

function autoGrow() {
  const box = $("question");
  box.style.height = "auto";
  box.style.height = `${box.scrollHeight}px`;
}

// ---------- start ----------

document.addEventListener("DOMContentLoaded", async () => {
  $("login-form").addEventListener("submit", onLogin);
  $("ask-form").addEventListener("submit", onAsk);
  $("logout-button").addEventListener("click", onLogout);
  $("question").addEventListener("input", autoGrow);
  $("question").addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
      e.preventDefault();
      $("ask-form").requestSubmit();
    }
  });

  // Already logged in (page reload)? The cookie decides; we just ask.
  const res = await api("/api/me");
  if (res.ok) showChat(res.data);
  else showLogin();
});
