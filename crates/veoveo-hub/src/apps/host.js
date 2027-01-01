"use strict";
// The Hub's MCP Apps host page (MCP Apps 2026-01-26, web host). It renders one App in
// its sandbox proxy, on the sandbox origin, and answers the App's requests: the host's
// own, and through the Hub's bridge, which runs them as the signed-in person. It accepts
// a message only from the proxy frame it created, at the sandbox origin.
(() => {
  const APPS_VERSION = "2026-01-26";
  const APP_LOCATION = "ai.veoveo/app-location";
  const MAX_LOCATION_BYTES = 3072;
  const METHOD_NOT_FOUND = -32601;
  const INVALID_PARAMS = -32602;
  const INTERNAL_ERROR = -32603;
  const config = JSON.parse(document.getElementById("app").textContent);
  const bridgePath = window.location.pathname;
  const taskMethods = new Set(["tasks/get", "tasks/update", "tasks/cancel"]);
  const bridged = new Set(["tools/call", "resources/list", "resources/read", ...taskMethods]);
  // The Tasks this view's calls created: the only Tasks it may ask about.
  const tasks = new Set();
  // The view's open listens, by request id: aborting one ends its stream at the Hub.
  const listens = new Map();
  // What reached the view's listens before it sent ui/notifications/initialized.
  const held = [];
  const scheme = window.matchMedia("(prefers-color-scheme: dark)");
  let initialized = false;
  let closed = false;
  let signedOut = false;

  document.documentElement.style.height = "100%";
  Object.assign(document.body.style, {
    margin: "0", height: "100%", overflow: "hidden", display: "flex", flexDirection: "column",
  });
  const header = document.getElementById("hub-app-header");
  const home = header.querySelector("a");
  const account = document.getElementById("hub-account");
  Object.assign(header.style, {
    display: "flex", flexWrap: "wrap", alignItems: "center", justifyContent: "space-between",
    gap: "0.25rem 1rem", padding: "0.375rem 0.875rem", font: "600 14px/1.4 system-ui, sans-serif",
  });
  Object.assign(home.style, {
    color: "inherit", textDecoration: "none", outlineOffset: "0.2rem", fontSize: "15px",
  });
  Object.assign(account.style, {
    display: "flex", flexWrap: "wrap", alignItems: "baseline", gap: "0.125rem 0.5rem",
    minWidth: "0", overflowWrap: "anywhere", fontSize: "13px",
  });
  const applyTheme = () => {
    document.documentElement.style.backgroundColor = scheme.matches ? "#14161a" : "#fff";
    const [background, text, muted, line] = scheme.matches
      ? ["#1e2127", "#e8eaee", "#9aa1ad", "#2c3038"]
      : ["#f4f5f7", "#16181d", "#5b616e", "#e1e4e9"];
    Object.assign(header.style, { background, color: text, borderBottom: "1px solid " + line });
    for (const label of account.querySelectorAll(".account-label, .account-name:has(+ .account-email)")) {
      Object.assign(label.style, { color: muted, fontWeight: "400" });
    }
  };
  applyTheme();
  const notice = document.createElement("p");
  notice.setAttribute("role", "status");
  Object.assign(notice.style, { display: "none", margin: "0", padding: "0.75rem 1rem", font: "14px system-ui, sans-serif" });
  const frame = document.createElement("iframe");
  frame.setAttribute("sandbox", "allow-scripts allow-same-origin");
  frame.setAttribute("referrerpolicy", "no-referrer");
  frame.title = config.title;
  // Keep the dimensions available to ui/initialize while the proxy loads and
  // the App replaces its default palette with the host's theme.
  Object.assign(frame.style, { visibility: "hidden", display: "block", border: "0", width: "100%", flex: "1 1 0", minHeight: "0" });
  let staticViewTimer;
  const reveal = () => {
    clearTimeout(staticViewTimer);
    frame.style.visibility = "visible";
  };
  frame.src = config.proxy;
  document.body.append(notice, frame);

  const show = (text) => {
    notice.textContent = signedOut ? "You are signed out. Reload the page to sign in again." : text;
    notice.style.display = "block";
  };
  const showSignedOut = () => {
    signedOut = true;
    account.replaceChildren();
    account.style.display = "none";
    show("");
  };
  const send = (message) => {
    if (frame.contentWindow !== null) frame.contentWindow.postMessage(message, config.sandbox);
  };
  const reply = (id, result) => send({ jsonrpc: "2.0", id, result });
  const fail = (id, code, message) => send({ jsonrpc: "2.0", id, error: { code, message } });
  const notify = (method, params) => {
    if (initialized) send({ jsonrpc: "2.0", method, params });
  };
  const isRecord = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
  const context = () => ({
    theme: scheme.matches ? "dark" : "light",
    displayMode: "fullscreen",
    availableDisplayModes: ["fullscreen"],
    containerDimensions: { width: frame.clientWidth, height: frame.clientHeight },
    locale: navigator.language,
    timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    platform: "web",
  });

  // One request through the Hub's bridge; its JSON-RPC response, or an error object.
  const bridge = async (method, params) => {
    let response;
    try {
      response = await fetch(bridgePath, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params: params ?? {} }),
        credentials: "same-origin",
        cache: "no-store",
        redirect: "error",
      });
    } catch {
      return { error: { code: INTERNAL_ERROR, message: "The Hub could not be reached." } };
    }
    if (response.status === 401) {
      showSignedOut();
      return { error: { code: INTERNAL_ERROR, message: "The person is signed out." } };
    }
    if (!response.ok) {
      return { error: { code: INTERNAL_ERROR, message: "The Hub could not complete this request." } };
    }
    try {
      const message = await response.json();
      if (isRecord(message) && (isRecord(message.error) || "result" in message)) return message;
    } catch {
      // A malformed answer is the Hub's failure, reported below.
    }
    return { error: { code: INTERNAL_ERROR, message: "The Hub answered malformed JSON-RPC." } };
  };

  // The read and the proxy navigation can finish in either order. A
  // second ready message cannot cause another read or another delivery.
  let proxyReady;
  const ready = new Promise((resolve) => { proxyReady = resolve; });
  const load = async () => {
    const answer = await bridge("resources/read", { uri: config.uri });
    if (closed) return;
    const contents = isRecord(answer.result) && Array.isArray(answer.result.contents) ? answer.result.contents : [];
    const view = contents.find((content) =>
      isRecord(content) && content.uri === config.uri && typeof content.text === "string" &&
      typeof content.mimeType === "string" && content.mimeType.startsWith("text/html"));
    if (view === undefined) {
      show(answer.error?.message ?? "The App sent no HTML view.");
      return;
    }
    await ready;
    if (closed || signedOut) return;
    send({
      jsonrpc: "2.0",
      method: "ui/notifications/sandbox-resource-ready",
      params: { html: view.text, sandbox: "allow-scripts", csp: config.csp },
    });
    // Static HTML can render without ever opening the MCP Apps bridge.
    staticViewTimer = setTimeout(reveal, 2000);
  };

  // What the view's listens deliver: unchanged, and only after the view initialized.
  const deliver = (message) => {
    if (initialized) send(message);
    else held.push(message);
  };
  const failure = (id, message) => ({ jsonrpc: "2.0", id, error: { code: INTERNAL_ERROR, message } });

  // A view's subscriptions/listen, on the bridge's event stream: each message of the
  // stream reaches the view as the server sent it, the listen's final response last.
  // Aborting the fetch ends the listen at the Hub and at the App's server.
  const listen = async (id, params) => {
    if (listens.has(id)) return fail(id, INVALID_PARAMS, "That listen is already open.");
    const control = new AbortController();
    listens.set(id, control);
    let answered = false;
    const finish = (message) => {
      if (answered) return;
      answered = true;
      deliver(message);
    };
    try {
      const response = await fetch(bridgePath, {
        method: "POST",
        headers: { "content-type": "application/json", accept: "text/event-stream, application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id, method: "subscriptions/listen", params }),
        credentials: "same-origin",
        cache: "no-store",
        redirect: "error",
        signal: control.signal,
      });
      if (response.status === 401) {
        showSignedOut();
        return finish(failure(id, "The person is signed out."));
      }
      if (response.status === 429) return finish(failure(id, "Too many live listens are open in this session."));
      if (!response.ok) return finish(failure(id, "The Hub could not complete this request."));
      if (!(response.headers.get("content-type") ?? "").startsWith("text/event-stream")) {
        const message = await response.json();
        return finish(isRecord(message) && message.id === id ? message : failure(id, "The Hub answered malformed JSON-RPC."));
      }
      const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
      let buffer = "";
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer = (buffer + value).replace(/\r\n?/g, "\n");
        let end;
        while ((end = buffer.indexOf("\n\n")) >= 0) {
          const data = buffer.slice(0, end).split("\n")
            .filter((line) => line.startsWith("data:"))
            .map((line) => line.slice(line.startsWith("data: ") ? 6 : 5))
            .join("\n");
          buffer = buffer.slice(end + 2);
          if (data === "") continue;
          const message = JSON.parse(data);
          if (!isRecord(message) || message.jsonrpc !== "2.0") continue;
          if ("id" in message && ("result" in message || "error" in message)) finish(message);
          else deliver(message);
        }
      }
      finish(failure(id, "The listen ended without an answer; listen again to resume."));
    } catch {
      if (!control.signal.aborted) finish(failure(id, "The Hub could not be reached."));
    } finally {
      listens.delete(id);
    }
  };
  const endListens = () => {
    for (const control of listens.values()) control.abort();
  };

  const request = async (message) => {
    const { id, method } = message;
    const params = isRecord(message.params) ? message.params : {};
    switch (method) {
      case "subscriptions/listen":
        return listen(id, params);
      case "ui/initialize":
        return reply(id, {
          protocolVersion: APPS_VERSION,
          hostInfo: config.host,
          hostCapabilities: { serverTools: {}, serverResources: {}, experimental: { [APP_LOCATION]: {} } },
          hostContext: context(),
        });
      case "ui/request-display-mode":
        return reply(id, { mode: "fullscreen" });
      case "ui/open-link":
        return openLink(id, params);
      case APP_LOCATION:
        return changeLocation(id, params);
      case "ping":
        return reply(id, {});
      default:
        break;
    }
    if (!bridged.has(method)) return fail(id, METHOD_NOT_FOUND, `${method} is not served by this host`);
    if (taskMethods.has(method) && !tasks.has(params.taskId)) {
      return fail(id, INVALID_PARAMS, "This App did not start that Task.");
    }
    const answer = await bridge(method, params);
    if (isRecord(answer.error)) return send({ jsonrpc: "2.0", id, error: answer.error });
    const result = answer.result;
    if (method === "tools/call" && isRecord(result) && result.resultType === "task" && typeof result.taskId === "string") {
      tasks.add(result.taskId);
    }
    return reply(id, result);
  };

  /* catalog-location:start */
  const catalogRecordLocation = (supplied, url, origin) => {
    if (url.origin !== origin || url.pathname !== "/catalog" || url.search
        || url.username || url.password || supplied.length > MAX_LOCATION_BYTES
        || !url.hash.startsWith("#record=")) return false;
    const encoded = url.hash.slice("#record=".length);
    const location = "/catalog#record=" + encoded;
    if (!encoded || (supplied !== location && supplied !== origin + location)) return false;
    try {
      const record = decodeURIComponent(encoded);
      if (encodeURIComponent(record) !== encoded
          || !/^[a-z][a-z0-9+.-]*:\/\//.test(record)
          || /[?#{}\\]/.test(record)) return false;
      const target = new URL(record);
      const scheme = target.protocol.slice(0, -1);
      if (["http", "https", "ui", "skill", "file", "ftp", "data", "javascript", "mailto", "ws", "wss", "blob"].includes(scheme)
          || target.href !== record || !target.hostname || target.hostname.includes("%")
          || target.username || target.password || target.port
          || /[\u0000-\u001f\u007f-\u009f\\]/.test(decodeURIComponent(record))) return false;
      return true;
    } catch {
      return false;
    }
  };
  /* catalog-location:end */

  // A view never frames a full web application: a frame nested in the view inherits its
  // sandbox and opaque origin, so it holds no session. The view opens top-level instead
  // its server's app origin, a program of the person's own Computer under `/computer/apps/`
  // on this origin, which reaches nobody else's, a file's page or another App's page; other
  // targets fail.
  const openLink = (id, params) => {
    const supplied = typeof params.url === "string" ? params.url : "";
    let url;
    try {
      url = new URL(supplied, window.location.origin);
    } catch {
      return fail(id, INVALID_PARAMS, "ui/open-link needs a URL.");
    }
    const appOrigin = Boolean(config.appOrigin) && url.origin === config.appOrigin;
    const catalog = catalogRecordLocation(supplied, url, window.location.origin);
    // The URL parser has already resolved dot segments, so the path is what it names.
    const computer = url.origin === window.location.origin
      && typeof config.computerApps === "string"
      && url.pathname.startsWith(config.computerApps)
      && url.pathname.length > config.computerApps.length;
    const view = url.origin === window.location.origin
      && typeof config.viewPages === "string"
      && url.pathname.startsWith(config.viewPages)
      && url.pathname.length > config.viewPages.length;
    const app = url.origin === window.location.origin
      && typeof config.appPages === "string"
      && url.pathname.startsWith(config.appPages)
      && url.pathname.length > config.appPages.length;
    if (app && Object.hasOwn(config.appDestinations, url.pathname)) {
      const path = supplied.split("?", 1)[0];
      if ((path !== url.pathname && path !== window.location.origin + url.pathname)
          || /[\u0000-\u001f\u007f#]/.test(supplied)
          || url.search.includes("\\")
          || url.pathname.length + url.search.length > MAX_LOCATION_BYTES
          || 1 + url.search.length > config.appOriginReturnBytes) {
        return fail(id, INVALID_PARAMS, "The App location is unavailable or invalid.");
      }
      const root = new URL(config.appDestinations[url.pathname]);
      root.search = url.search;
      url = root;
    }
    if (!appOrigin && !computer && !view && !app && !catalog) {
      return fail(id, INVALID_PARAMS, "This host opens only the App's own server's app origin, Apps, files, catalog records and your own Computer's programs.");
    }
    // The page itself goes there: no pop-up to block and no opener to reach back.
    reply(id, {});
    window.location.assign(url.href);
  };

  const sendLocation = () => notify("ui/notifications/tool-input", {
    arguments: Object.fromEntries(new URLSearchParams(window.location.search)),
  });
  const changeLocation = (id, params) => {
    const { action, arguments: args } = params;
    if (!initialized || !["push", "replace", "close"].includes(action) || !isRecord(args)) {
      return fail(id, INVALID_PARAMS, "An initialized view can change its App query.");
    }
    const entries = Object.entries(args);
    if (entries.length > 16 || entries.some(([key, value]) =>
      !/^[a-zA-Z][a-zA-Z0-9_.~-]{0,63}$/.test(key) || typeof value !== "string" || value.length > MAX_LOCATION_BYTES)) {
      return fail(id, INVALID_PARAMS, "App query arguments must have short names and string values.");
    }
    const url = new URL(window.location.href);
    for (const [key, value] of entries) {
      if (action === "close") url.searchParams.delete(key);
      else url.searchParams.set(key, value);
    }
    if (url.pathname.length + url.search.length > MAX_LOCATION_BYTES) {
      return fail(id, INVALID_PARAMS, "The App address is too long.");
    }
    try {
      const history = window.history;
      if (action === "close" && history.state?.[APP_LOCATION] === bridgePath) {
        history.back();
        return reply(id, {});
      }
      if (url.search !== window.location.search) {
        if (action === "push") history.pushState({ ...history.state, [APP_LOCATION]: bridgePath }, "", url);
        else history.replaceState(history.state, "", url);
      }
      if (action === "close") sendLocation();
      reply(id, {});
    } catch {
      fail(id, INTERNAL_ERROR, "The App address could not be changed.");
    }
  };

  window.addEventListener("message", (event) => {
    if (event.source !== frame.contentWindow || event.origin !== config.sandbox) return;
    const message = event.data;
    if (!isRecord(message) || message.jsonrpc !== "2.0" || typeof message.method !== "string") return;
    if (!("id" in message)) {
      if (message.method === "ui/notifications/sandbox-proxy-ready") proxyReady();
      else if (message.method === "ui/notifications/initialized") {
        initialized = true;
        reveal();
        for (const message of held.splice(0)) send(message);
        // The address this page was opened at, as MCP Apps gives a view what it was opened with.
        if (window.location.search) sendLocation();
      } else if (message.method === "notifications/cancelled" && isRecord(message.params)) {
        // The view ends its listen; a cancelled request is answered no more.
        listens.get(message.params.requestId)?.abort();
      }
      return;
    }
    if (typeof message.id !== "string" && typeof message.id !== "number") return;
    void request(message);
  });
  window.addEventListener("popstate", sendLocation);
  scheme.addEventListener("change", () => {
    applyTheme();
    notify("ui/notifications/host-context-changed", { theme: context().theme });
  });
  new ResizeObserver(() =>
    notify("ui/notifications/host-context-changed", { containerDimensions: context().containerDimensions })).observe(frame);
  window.addEventListener("pagehide", () => {
    closed = true;
    clearTimeout(staticViewTimer);
    if (initialized) send({ jsonrpc: "2.0", id: "teardown", method: "ui/resource-teardown", params: {} });
    endListens();
  });
  window.addEventListener("pageshow", (event) => {
    if (event.persisted && closed && !initialized) window.location.reload();
  });
  void load();
})();
