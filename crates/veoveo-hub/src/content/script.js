// This document runs only on the item's isolated origin. No Rhai is evaluated here.
(() => {
  "use strict";
  const $ = id => document.getElementById(id);
  const file = JSON.parse($("file").textContent);
  const base = file.path.slice(0, file.path.lastIndexOf("/") + 1);
  const keywords = new Set("as break catch const continue do else export false fn for if import in is let loop private return switch this throw true try until while".split(" "));
  const maxFile = 512 * 1024;
  const maxFiles = 24;
  const maxBytes = 2 * maxFile;

  function relative(path) {
    return path.length <= 1024 && !/[\\%?#:\x00-\x1f\x7f]/.test(path) &&
      path.split("/").every(part => part && ![".", "..", "_veoveo"].includes(part));
  }
  function localPath(path) {
    if (!relative(path)) throw Error("Unsafe reference");
    return base + path.split("/").map(encodeURIComponent).join("/");
  }

  // A lexical outline is navigation help only. The selected runtime owns validation.
  function analyze(text) {
    const tokens = [], functions = [], imports = [], refs = [], terms = [];
    const pattern = /\/\/[^\n]*|\/\*|["'\x60]|[A-Za-z_]\w*|0x[\da-fA-F_]+|\d[\d_]*(?:\.\d+)?|::|[\s]+|./gy;
    let match, line = 1, partial = false;
    while ((match = pattern.exec(text))) {
      let raw = match[0], kind = "";
      if (raw === "/*") {
        let depth = 1, index = pattern.lastIndex;
        while (depth && index < text.length) {
          const pair = text.slice(index, index + 2);
          if (pair === "/*") { depth++; index += 2; }
          else if (pair === "*/") { depth--; index += 2; }
          else index++;
        }
        pattern.lastIndex = index;
        raw = text.slice(match.index, index);
        kind = "comment";
      } else if (raw.startsWith("//")) kind = "comment";
      else if (/^["'\x60]$/.test(raw)) {
        let index = pattern.lastIndex;
        while (index < text.length) {
          const ch = text[index++];
          if (ch === raw) break;
          if (ch === "\\") index++;
        }
        pattern.lastIndex = index;
        raw = text.slice(match.index, index);
        kind = "str";
      } else if (keywords.has(raw)) kind = "kw";
      else if (/^\d/.test(raw)) kind = "num";
      else if (/^[+=>!<*&|\/-]/.test(raw)) kind = "op";
      tokens.push({raw, kind, line});
      line += raw.split("\n").length - 1;
      if (tokens.length > 100000 || line > 16000) throw Error("Too many tokens or lines for the explorer. Download the file to inspect it.");
    }
    const code = tokens.filter(t => t.kind !== "comment" && t.raw.trim());
    for (const [i, t] of code.entries()) {
      const next = code[i+1], prior = code[i-1];
      if (t.raw === "import") {
        const path = next?.raw.slice(1, -1);
        if (!next || !/^"[^"]+\.rhai"$/.test(next.raw) || !relative(path) ||
            !["as", ";"].includes(code[i+2]?.raw)) { partial = true; continue; }
        next.target = path;
        imports.push({path, alias: code[i+2].raw === "as" ? code[i+3]?.raw : null});
      } else if (next?.raw === "(" && /^[A-Za-z_]/.test(t.raw) && !t.kind) {
        t.kind = "fn";
        if (prior?.raw === "fn") functions.push({name:t.raw, line:t.line});
        else if (prior?.raw === "::") t.alias = code[i-2]?.raw;
      } else if (t.kind === "str") {
        const value = t.raw.slice(1, -1);
        if (/\.(jsonld|ya?ml|ttl|owl)$/i.test(value) && relative(value)) refs.push({value, line:t.line});
        if (/^https?:\/\/[^\s]+$/.test(value)) terms.push({value, line:t.line});
      }
    }
    return {tokens, functions, imports, refs, terms, partial, line};
  }

  async function read(path, budget, signal) {
    if (!path.startsWith("/") || !relative(decodeURIComponent(path.slice(1))) ||
        new URL(path, location.origin).origin !== location.origin) throw Error("Invalid file address");
    for (const part of path.slice(1).split("/")) {
      if (decodeURIComponent(part).includes("/")) throw Error("Invalid file segment");
    }
    const response = await fetch(path, {cache:"no-store", credentials:"omit", redirect:"error", signal});
    if (!response.ok) throw Error("Cannot read this file (" + response.status + ")");
    const reader = response.body.getReader(), bytes = new Uint8Array(Math.min(maxFile, budget));
    let length = 0;
    while (true) {
      const {done, value} = await reader.read();
      if (done) break;
      if (length + value.length > bytes.length) {
        await reader.cancel();
        throw Error("File exceeds the explorer’s size limit");
      }
      bytes.set(value, length);
      length += value.length;
    }
    const data = bytes.subarray(0, length);
    const text = new TextDecoder("utf-8", {fatal:true, ignoreBOM:true}).decode(data);
    const identity = response.headers.get("Content-Location") ?? "";
    const revision = identity.match(/\/@([0-9a-f]{64})\//)?.[1];
    const hash = await crypto.subtle.digest("SHA-384", data);
    const digest = "sha384:" + Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, "0")).join("");
    return {text, length, tip:file.revisionHeader ? response.headers.get(file.revisionHeader) : null, identity, revision, digest};
  }

  async function load(signal) {
    const files = new Map(), queue = new Set([""]);
    let budget = maxBytes, issue = "";
    for (const path of queue) {
      try {
        const item = await read(path ? localPath(path) : file.path, budget, signal);
        budget -= item.length;
        if (path && item.tip !== files.get("").tip) throw Error("The revision changed");
        const parsed = analyze(item.text);
        files.set(path, {...parsed, ...item});
        if (parsed.partial) issue = "Only literal relative .rhai imports can be traced.";
        for (const edge of parsed.imports) {
          if (queue.size < maxFiles) queue.add(edge.path);
          else if (!queue.has(edge.path)) issue = "The dependency graph exceeds the file limit.";
        }
      } catch (error) {
        if (!path || signal.aborted) throw error;
        issue = "Incomplete graph · " + path + " · " + error.message;
      }
    }
    return {files, issue};
  }

  function node(tag, label, kind) {
    const el = document.createElement(tag);
    if (label != null) el.textContent = label;
    if (kind) el.className = kind;
    return el;
  }
  function action(label, click, line) {
    const button = node("button", label);
    if (click) button.onclick = click;
    else button.disabled = true;
    if (line) button.append(node("small", line));
    return button;
  }
  const narrow = matchMedia("(max-width:640px)");
  function outline(show) {
    $("outline").hidden = !show;
    $("toggle").setAttribute("aria-expanded", String(show));
  }
  outline(!narrow.matches);
  $("toggle").onclick = () => outline($("outline").hidden);
  let graph, selected = "", marks = [], marked = "", generation = 0;
  function notice(message) {
    $("notice").textContent = message;
    $("notice").hidden = !message;
  }
  function sidebar() {
    const nav = $("outline"), visited = new Set();
    nav.replaceChildren(node("h2", "Dependencies"));
    function branch(path) {
      const list = node("li"), entry = graph.files.get(path);
      const link = action(path || file.filename, entry && (() => show(path)));
      link.prepend(node("span", path ? "↳" : "◇"));
      if (path === selected) link.setAttribute("aria-current", "true");
      list.append(link);
      if (!entry || visited.has(path)) return list;
      visited.add(path);
      const children = node("ul");
      for (const child of new Set(entry.imports.map(i => i.path).slice(0, maxFiles))) children.append(branch(child));
      if (children.childElementCount) list.append(children);
      return list;
    }
    const tree = node("ul");
    tree.append(branch(""));
    nav.append(tree);
    const item = graph.files.get(selected);
    if (!graph.files.get("").imports.length) nav.append(node("p", "No literal imports"));
    nav.append(node("h2", "Functions · " + item.functions.length));
    if (!item.functions.length) nav.append(node("p", "No named functions"));
    for (const fn of item.functions.slice(0, 512)) {
      const link = action(fn.name, () => jump(fn.line), fn.line);
      link.prepend(node("span","ƒ"));
      nav.append(link);
    }
    if (item.refs.length || item.terms.length) {
      nav.append(node("h2", "Source references"), node("p","Literal paths and URIs in this file"));
      for (const ref of item.refs.slice(0, 48)) nav.append(action(ref.value, () => preview(ref), ref.line));
      for (const ref of item.terms.slice(0, 48)) nav.append(action(ref.value, () => jump(ref.line), ref.line));
    }
    if (item.revision) nav.append(node("h2","Contributing revision"), node("p",item.revision));
  }
  function jump(line) {
    if (narrow.matches) outline(false);
    const row = $("code").firstElementChild?.children[line-1];
    if (!row) return;
    $("code").querySelector(".active")?.classList.remove("active");
    row.classList.add("active");
    row.scrollIntoView({block:"center"});
  }
  function show(path) {
    generation++;
    selected = path;
    const item = graph.files.get(path), article = node("article");
    $("path").textContent = path || file.filename;
    $("info").textContent = item.line + " lines";
    $("download").href = path ? localPath(path) : file.path;
    $("download").download = path.split("/").pop() || file.filename;
    $("download").hidden = false;
    notice(graph.issue);
    sidebar();
    if (narrow.matches) outline(false);
    const aliases = new Map(item.imports.map(edge => [edge.alias, edge.path]));
    const functions = new Map();
    for (const [name, source] of graph.files) functions.set(name, new Map(source.functions.map(fn => [fn.name,fn.line])));
    let row;
    function newline() {
      row = node("div", null, "line");
      if (!path && marks[article.childElementCount]) row.classList.add(marked);
      article.append(row);
    }
    newline();
    for (const token of item.tokens) {
      const target = token.alias ? aliases.get(token.alias) : path;
      const line = token.kind === "fn" && functions.get(target)?.get(token.raw);
      for (const [index, part] of token.raw.split("\n").entries()) {
        if (index) newline();
        if (!part) continue;
        let span;
        if (token.target && graph.files.has(token.target)) span = action(part, () => show(token.target));
        else if (line && (target !== path || line !== token.line)) span = action(part, () => { if (target !== selected) show(target); jump(line); });
        else if (token.kind) span = node("span",part);
        else {row.append(part); continue;}
        span.className = token.kind;
        row.append(span);
      }
    }
    $("code").replaceChildren(article);
    $("code").scrollTo(0,0);
  }
  async function preview(ref) {
    const id = ++generation;
    const back = action("← Return to script", () => { show(selected); jump(ref.line); });
    $("code").replaceChildren(back);
    $("path").textContent = ref.value;
    $("info").textContent = "";
    $("download").hidden = true;
    outline(false);
    notice("Reading reference…");
    try {
      const data = await read(localPath(ref.value), maxFile, AbortSignal.timeout(10000));
      if (id !== generation) return;
      if (data.tip !== graph.files.get("").tip) throw Error("The revision changed");
      $("code").append(node("pre",data.text));
      notice("Authored reference · " + ref.value);
    } catch (error) { if (id === generation) notice(error.message); }
  }

  async function source() {
    const current = await load(AbortSignal.timeout(14000));
    const root = current.files.get("");
    if (current.files.size !== graph.files.size || [...current.files].some(([key, value]) =>
        value.digest !== graph.files.get(key)?.digest || value.identity !== graph.files.get(key)?.identity ||
        value.tip !== graph.files.get(key)?.tip)) throw Error("Source changed. Reload the script.");
    const modules = [];
    for (const [importPath, item] of current.files) {
      if (!importPath || !item.revision) continue;
      const {identity, revision, digest} = item;
      modules.push({pin:{importPath, identity, revision, digest}, source:item.text});
    }
    return {script:root.text, modules};
  }
  async function fingerprints() {
    const lines = graph.files.get("").text.split(/\r?\n/);
    if (lines.length > 4000) throw Error("Comparison is limited to 4,000 lines per file.");
    const encoder = new TextEncoder();
    return Promise.all(lines.map(async line => {
      const hash = await crypto.subtle.digest("SHA-256", encoder.encode(line));
      return Array.from(new Uint8Array(hash).slice(0, 16)).join(".");
    }));
  }
  const ready = load(AbortSignal.timeout(18000)).then(result => {
    graph = result;
    show("");
  }).catch(error => notice(error.message));
  // The item's frame-ancestors policy allows only the issuer and self. Only the
  // cross-origin parent may request a reply, over its one-use channel.
  window.addEventListener("message", async event => {
    const port = event.ports[0];
    if (event.source !== parent || event.origin === location.origin || !port) return;
    try {
      await ready;
      if (!graph) throw Error("Source unavailable");
      const msg = event.data;
      let value;
      if (msg.kind === "source") value = await source();
      else if (msg.kind === "lines") value = await fingerprints();
      else if (msg.kind === "jump") { show(""); jump(msg.line); }
      else if (msg.kind === "marks") {
        marks = msg.marks;
        if (msg.compare) outline(false);
        else if (!narrow.matches) outline(true);
        marked = msg.color;
        show("");
      } else return;
      port.postMessage({value});
    } catch (error) { port.postMessage({error:error.message}); }
    finally { port.close(); }
  });
})();
