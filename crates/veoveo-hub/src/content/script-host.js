// The issuer drives each operation. There is no incoming frame command surface.
(() => {
  "use strict";
  const $ = id => document.getElementById(id);
  const config = JSON.parse($("view").textContent);
  if (!config.script) return;
  const pin = config.location;
  const primary = {frame:$("content"), origin:config.origin, url:location.pathname};
  const aside = document.querySelector("aside");
  const choice = $("choice");

  async function post(url, input, signal) {
    const response = await fetch(url, {method:"POST", credentials:"same-origin", cache:"no-store",
      redirect:"error", headers:{"Content-Type":"application/json", Accept:"application/json"},
      body:JSON.stringify(input), signal:signal ? AbortSignal.any([signal, AbortSignal.timeout(45000)]) : AbortSignal.timeout(20000)});
    if (!response.ok) throw Error("Request refused (" + response.status + "). Refresh to check access.");
    return response.json();
  }

  function ask(view, kind, data = {}) {
    return new Promise((resolve,reject) => {
      const {port1,port2} = new MessageChannel();
      const timer = setTimeout(() => {
        port1.close();
        reject(Error("Source unavailable. Reload the script."));
      }, 20000);
      port1.onmessage = ({data:reply}) => {
        port1.close();
        clearTimeout(timer);
        if (reply.error) reject(Error(reply.error));
        else resolve(reply.value);
      };
      view.frame.contentWindow.postMessage({kind,...data},view.origin,[port2]);
    });
  }

  // Catalog replaces one provider slot at a time. Keep unrelated choices and
  // cancel outstanding reads whenever the selected descriptor disappears.
  const slots = new Map(), options = new Map();
  let epoch, stream, current, request, validatedBy;
  let retry, restore = "", delay = 1000;
  function stopDiscovery() {
    clearTimeout(retry);
    stream?.abort();
    clearCatalog();
  }
  function clearSelection() {
    request?.abort();
    current = validatedBy = null;
    $("validate").disabled = true;
    $("context").replaceChildren();
    $("handoff").replaceChildren();
    $("diagnostics").replaceChildren();
    choice.value = "";
  }
  function clearCatalog() {
    clearSelection();
    slots.clear();
    options.clear();
    choice.length = 1;
    epoch = null;
  }
  function accept(message) {
    if (message.type === "closed") {
      stopDiscovery();
      restore = "";
      $("status").textContent = "Session ended. Reload to sign in.";
      return;
    }
    if (message.type === "heartbeat") delay = 1000;
    if (message.type === "reset") {
      clearCatalog();
      epoch = message.epoch;
      if (restore && JSON.parse(restore).epoch !== epoch) restore = "";
      $("status").textContent = "Discovering scripting tools…";
      return;
    }
    if (message.type !== "slot" || message.epoch !== epoch) return;
    const old = slots.get(message.slot);
    if (old && message.revision < old.revision) return;
    const job = message.job ?? old?.job;
    slots.set(message.slot, {job, revision:message.revision});
    if (job?.surface !== "tools") return;
    const keep = choice.value;
    options.clear();
    const items = message.status === "unavailable" ? [] : message.items.filter(row => row.rhai);
    slots.get(message.slot).items = items;
    for (const {job, items} of slots.values()) {
      for (const row of items ?? []) {
        const selection = {epoch,job,id:row.id,digest:row.digest};
        options.set(JSON.stringify(selection), selection);
      }
    }
    if (keep && !options.has(keep)) clearSelection();
    choice.length = 1;
    for (const [key, option] of options) choice.add(new Option(option.id,key));
    choice.value = options.has(keep) ? keep : "";
    if (choice.value) return;
    if (restore && options.has(restore)) {
      choice.value = restore;
      void choice.onchange();
      return;
    }
    $("status").textContent = options.size ? "Choose the tool that uses this script." : "No scripting tools advertised yet.";
  }

  async function discover() {
    stopDiscovery();
    $("status").textContent = "Reading your current MCP profile…";
    stream = new AbortController();
    const {signal} = stream;
    const timeout = new AbortController();
    let timer;
    const watch = () => {
      clearTimeout(timer);
      timer = setTimeout(() => timeout.abort(), 30000);
    };
    watch();
    try {
      const response = await fetch("/catalog/stream", {method:"POST", credentials:"same-origin",
        cache:"no-store", redirect:"error", headers:{Accept:"application/x-ndjson"},
        signal:AbortSignal.any([signal,timeout.signal])});
      if (signal.aborted) return;
      if ([401,403].includes(response.status)) return accept({type:"closed"});
      if (!response.ok) throw Error();
      const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
      let buffer = "";
      while (!signal.aborted) {
        const {value,done} = await reader.read();
        if (signal.aborted) return;
        if (done) throw Error();
        watch();
        buffer += value;
        const lines = buffer.split("\n");
        buffer = lines.pop();
        if (buffer.length > 8 * 1024 * 1024) throw Error();
        for (const line of lines) {
          if (signal.aborted) return;
          if (line.trim()) accept(JSON.parse(line));
        }
      }
    } catch {
      if (signal.aborted) return;
      restore = choice.value || restore;
      stopDiscovery();
      if (document.hidden || aside.hidden) return;
      $("status").textContent = "Connection lost. Reconnecting…";
      retry = setTimeout(discover, delay);
      delay = Math.min(delay * 2, 15000);
    } finally {
      clearTimeout(timer);
    }
  }
  function runtime(open) {
    aside.hidden = !open;
    $("runtime").setAttribute("aria-expanded", String(open));
    if (open) discover();
    else { restore = ""; stopDiscovery(); }
  }
  $("runtime").onclick = () => runtime(aside.hidden);
  $("dismiss").onclick = () => runtime(false);
  $("refresh").onclick = () => { restore = choice.value; discover(); };
  function button(label, action) {
    const el = document.createElement("button");
    el.textContent = label;
    el.onclick = action;
    return el;
  }
  function handoff(info, selection, signal) {
    if (!pin || !info.app) return;
    for (const input of info.sourceInputs) {
      const owner = info.app.owner;
      const label = "Explore in " + owner.charAt(0).toUpperCase() + owner.slice(1) + " · " + input + " ↗";
      $("handoff").append(button(label, async () => {
        try {
          const fresh = await post("/catalog/rhai", selection, signal);
          if (signal.aborted) return;
          if (fresh.epoch !== epoch || fresh.app?.path !== info.app.path || !fresh.sourceInputs.includes(input)) throw Error();
          const url = new URL(fresh.app.path, location.origin);
          if (url.origin !== location.origin || !url.pathname.startsWith("/apps/")) throw Error();
          url.searchParams.set(input, location.origin + pin.source);
          location.assign(url);
        } catch { if (!signal.aborted) discover(); }
      }));
    }
  }
  choice.onchange = async () => {
    restore = "";
    const key = choice.value;
    clearSelection();
    choice.value = key;
    const selection = options.get(key);
    if (!selection) return;
    request = new AbortController();
    const {signal} = request;
    $("status").textContent = "Checking context…";
    try {
      const info = await post("/catalog/rhai", selection, signal);
      if (signal.aborted || info.epoch !== epoch) return;
      $("status").textContent = info.uri + " · " + info.validationTool;
      renderRhaiContext($("context"), info.context);
      handoff(info, selection, signal);
      current = selection;
      validatedBy = info.validationTool;
      $("validate").title = "Send a fresh copy and its imports to " + validatedBy + " for a read-only check";
      $("validate").disabled = false;
    } catch {
      if (!signal.aborted) $("status").textContent = "Context unavailable. Refresh to check again.";
    }
  };
  $("validate").onclick = async () => {
    if (!current || $("validate").disabled) return;
    $("validate").disabled = true;
    const {signal} = request, selection = current;
    const panel = $("diagnostics");
    panel.textContent = "Checking this source and its imports…";
    try {
      const source = await ask(primary, "source");
      if (signal.aborted) return;
      for (const {pin} of source.modules) {
        const identity = new URL(pin.identity, location.origin);
        if (!pin.identity.startsWith("/") || identity.origin !== location.origin ||
            identity.search || identity.hash || !identity.pathname.includes("/@" + pin.revision + "/")) throw Error("Invalid module identity");
        pin.identity = identity.href;
      }
      const reply = await post("/catalog/rhai/validate", {selection,source}, signal);
      if (signal.aborted || reply.epoch !== epoch || reply.validationTool !== validatedBy) return;
      panel.textContent = reply.validation.valid ? "✓ Valid · no execution" : "Validation failed";
      for (const d of reply.validation.diagnostics) {
        const where = d.line ? "Line " + d.line + (d.column ? ", column " + d.column : "") : "";
        const label = [where,d.phase,d.stage,d.message].filter(Boolean).join(" · ");
        const item = button(label, () => ask(primary, "jump", {line:d.line}).catch(() => {}));
        item.disabled = !d.line;
        panel.append(item);
      }
    } catch (error) { if (!signal.aborted) panel.textContent = error.message; }
    finally { if (!signal.aborted) $("validate").disabled = false; }
  };

  // Compare only explicitly selected immutable files from this owner and repository.
  function otherFile(value) {
    let path = pin.path, revision = pin.revision;
    if (/^[a-f0-9]{64}$/.test(value)) revision = value;
    else if (/^[A-Za-z0-9_-][A-Za-z0-9_.-]*\.rhai$/i.test(value)) path = path.slice(0,path.lastIndexOf("/")+1) + value;
    else {
      const url = new URL(value, location.origin);
      if (url.origin !== location.origin || url.search || url.hash || !url.pathname.startsWith(pin.viewPrefix)) throw Error("Use a pinned link from the same repository.");
      const parts = url.pathname.slice(pin.viewPrefix.length).split("/");
      revision = parts.shift();
      path = parts.join("/");
    }
    if (!/^[a-f0-9]{64}$/.test(revision) || !/\.rhai$/i.test(path) ||
        path.split("/").some(p => !p || /[\\/?#%\x00-\x1f]/.test(decodeURIComponent(p)) ||
          ["..",".","_veoveo"].includes(decodeURIComponent(p)))) throw Error("Use an immutable revision or pinned Rhai link.");
    return {revision,path,url:pin.viewPrefix + revision + "/" + path};
  }
  // Bounded longest common subsequence of line fingerprints. No source is exchanged.
  function changes(a,b) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length > 4000 || b.length > 4000 ||
        a.length * b.length > 4000000) throw Error("Files too large to compare.");
    const rows = Array.from({length:a.length+1}, () => new Uint16Array(b.length+1));
    for (let i=1; i<=a.length; i++) for (let j=1; j<=b.length; j++) {
      rows[i][j] = a[i-1] === b[j-1] ? rows[i-1][j-1]+1 : Math.max(rows[i-1][j], rows[i][j-1]);
    }
    const left = [], right = [];
    let i=a.length, j=b.length;
    while (i || j) {
      if (i && j && a[i-1] === b[j-1]) { i--; j--; }
      else if (!j || (i && rows[i-1][j] >= rows[i][j-1])) left[--i] = true;
      else right[--j] = true;
    }
    return [left,right];
  }
  let second, comparison = 0;
  function resetComparison() {
    comparison++;
    second?.frame.remove();
    second = null;
    $("before").hidden = $("second").hidden = true;
    $("stats").textContent = "";
    void ask(primary,"marks",{marks:[],color:"remove"}).catch(() => {});
  }
  function compare(open) {
    $("comparison").hidden = !open;
    if (open) $("other").focus();
    else resetComparison();
  }
  if (pin) {
    $("revision").textContent = "@" + pin.revision.slice(0,10);
    $("revision").title = pin.revision;
    $("compare").hidden = false;
    $("compare").onclick = () => compare($("comparison").hidden);
    $("close").onclick = () => compare(false);
    $("other").onkeydown = event => { if (event.key === "Enter") $("show").click(); };
    $("show").onclick = async () => {
      resetComparison();
      const id = comparison;
      $("stats").textContent = "Reading revisions…";
      try {
        const other = otherFile($("other").value.trim());
        const {origin} = await post(other.url);
        if (comparison !== id) return;
        const frame = document.createElement("iframe");
        frame.title = "Comparison script";
        frame.sandbox = primary.frame.sandbox.value;
        frame.src = origin + "/_veoveo/view/" + other.path;
        second = {origin, frame, url:other.url};
        $("before").textContent = pin.path + " · @" + pin.revision.slice(0,10);
        $("after").textContent = other.path + " · @" + other.revision.slice(0,10);
        $("before").hidden = $("second").hidden = false;
        await new Promise(resolve => { frame.onload = resolve; $("second").append(frame); });
        if (comparison !== id) return;
        const [a,b] = await Promise.all([ask(primary,"lines"),ask(second,"lines")]);
        if (comparison !== id) return;
        const [left,right] = changes(a,b);
        await Promise.all([ask(primary,"marks",{marks:left,compare:true,color:"remove"}),ask(second,"marks",{marks:right,compare:true,color:"add"})]);
        if (comparison === id) $("stats").textContent = "−" + left.filter(Boolean).length + "  +" + right.filter(Boolean).length + " lines";
      } catch (error) {
        if (comparison !== id) return;
        resetComparison();
        $("stats").textContent = error.message;
      }
    };
  }
  async function renew() {
    try {
      if ((await post(primary.url)).origin !== primary.origin) return location.reload();
      const active = second;
      if (active && (await post(active.url)).origin !== active.origin && active === second) resetComparison();
    } catch { location.reload(); }
  }
  setInterval(renew, 15 * 60 * 1000);
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) { restore = choice.value; stopDiscovery(); }
    else { void renew(); if (!aside.hidden) discover(); }
  });
})();
