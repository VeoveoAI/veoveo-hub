// Read the same private, server-rendered document. Never accumulate old cards.
(() => {
  const delays = [500, 1000, 2000, 4000, 8000];
  let timer, current, attempt = 0;
  const home = () => document.querySelector("main[data-home]");

  function cancel() {
    clearTimeout(timer);
    current?.abort();
    current = null;
  }

  function schedule() {
    if (!document.hidden && home().querySelector("[data-partial]") && attempt < delays.length) {
      timer = setTimeout(refresh, delays[attempt++]);
    }
  }

  async function refresh() {
    cancel();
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
      schedule();
    } catch {
      if (request !== current) return;
      const retry = document.createElement("a");
      retry.href = "/";
      retry.textContent = "Reload apps";
      home().replaceChildren(retry);
    } finally {
      clearTimeout(timeout);
    }
  }

  document.addEventListener("visibilitychange", () => {
    if (document.hidden) cancel();
    else { attempt = 0; refresh(); }
  });
  addEventListener("pagehide", cancel);
  addEventListener("pageshow", event => { if (event.persisted) refresh(); });
  schedule();
})();
