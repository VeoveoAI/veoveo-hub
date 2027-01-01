// The stream carries invalidations only. Only the private document supplies cards.
(() => {
  const delays = [500, 1000, 2000, 4000, 8000];
  let timer, reconnect, current, watch, attempt = 0, failures = 0;
  const home = () => document.querySelector("main[data-home]");

  function cancelRead() {
    clearTimeout(timer);
    current?.abort();
    current = null;
  }

  function stop() {
    cancelRead();
    clearTimeout(reconnect);
    watch?.abort();
    watch = null;
  }

  function unavailable() {
    const retry = document.createElement("a");
    retry.href = "/";
    retry.textContent = "Reload apps";
    home().replaceChildren(retry);
  }

  function retry() {
    if (!document.hidden && attempt < delays.length) {
      timer = setTimeout(refresh, delays[attempt++]);
    }
  }

  async function refresh() {
    cancelRead();
    const request = current = new AbortController();
    const timeout = setTimeout(() => request.abort(), 10000);
    try {
      const response = await fetch("/", {
        cache: "no-store", mode: "same-origin", redirect: "error", signal: request.signal
      });
      if (!response.ok) throw new Error();
      const doc = new DOMParser().parseFromString(await response.text(), "text/html");
      const next = doc.querySelector("main[data-home]");
      if (!next) throw new Error();
      if (request !== current) return;
      const focus = document.activeElement?.href;
      home().replaceWith(next);
      if (focus) [...next.querySelectorAll("a")].find(a => a.href === focus)?.focus({preventScroll:true});
      if (next.querySelector("[data-partial]")) retry();
    } catch {
      if (request !== current) return;
      unavailable();
      retry();
    } finally {
      clearTimeout(timeout);
    }
  }

  async function connect() {
    if (document.hidden || watch) return;
    const stream = watch = new AbortController();
    let deadline, buffer = "", initial = true;
    function arm() {
      clearTimeout(deadline);
      deadline = setTimeout(() => stream.abort(), 20000);
    }
    arm();
    try {
      const response = await fetch("/catalog/changes", {
        method: "POST", cache: "no-store", mode: "same-origin", redirect: "error", signal: stream.signal
      });
      if (!response.ok) throw new Error();
      const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
      while (watch === stream) {
        const {value, done} = await reader.read();
        if (watch !== stream) return;
        if (done) throw new Error();
        const lines = (buffer + value).split("\n");
        buffer = lines.pop();
        if (buffer.length > 128) throw new Error();
        for (const line of lines) {
          const {type} = JSON.parse(line);
          if (type === "closed") {
            stop();
            unavailable();
            return;
          }
          arm();
          if (type === "alive") { failures = 0; continue; }
          if (type !== "refresh" && type !== "renew") throw new Error();
          cancelRead();
          if (!initial && type === "refresh") {
            home().querySelectorAll("[data-app]").forEach(card => card.remove());
          }
          initial = false;
          attempt = 0;
          timer = setTimeout(refresh, 50);
        }
      }
    } catch {
      if (watch !== stream) return;
      stop();
      unavailable();
      reconnect = setTimeout(connect, delays[Math.min(failures++, delays.length - 1)]);
    } finally {
      clearTimeout(deadline);
    }
  }

  function leave() {
    stop();
    unavailable();
  }
  document.addEventListener("visibilitychange", () => document.hidden ? leave() : connect());
  addEventListener("pagehide", leave);
  addEventListener("pageshow", event => { if (event.persisted) connect(); });
  connect();
})();
