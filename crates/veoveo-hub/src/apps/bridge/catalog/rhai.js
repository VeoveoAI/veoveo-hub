// Shared by the native Catalog and the trusted script toolbar. All metadata is text.
function renderRhaiContext(panel, context) {
  const profile = context.profile;
  if (context.revision !== 1 || context.convention !== "ai.veoveo/rhai" || !profile) return;
  function add(parent, tag, label) {
    const node = document.createElement(tag);
    if (label != null) node.textContent = label;
    parent.append(node);
    return node;
  }
  function disclosure(parent, title) {
    const details = add(parent, "details");
    add(details, "summary", title);
    return details;
  }
  const root = add(panel, "div");
  root.className = "rhai-context";
  add(root, "strong", profile.name + " · v" + context.revision);
  add(root, "p", "Imports · " + profile.imports);
  for (const [name, phase] of Object.entries(profile.phases ?? {})) {
    const data = context.phases?.[name];
    const section = add(root, "section");
    add(section, "h3", name.replaceAll("_", " "));
    for (const entry of phase.entries ?? []) {
      const title = entry.kind === "script_body" ? "Script body"
        : entry.function.name + " / " + entry.function.arity + (entry.optional ? " (optional)" : "");
      const spec = data?.entries?.find(e => e.entry.kind === entry.kind &&
        e.entry.function?.name === entry.function?.name && e.entry.function?.arity === entry.function?.arity);
      add(section, "code", title);
      if (spec) add(section, "p", (spec.parameters ?? []).join(", ") + " → " + spec.result);
    }
    for (const effect of profile.effects ?? []) {
      if (!effect.phases.includes(name)) continue;
      const call = effect.callable;
      add(section, "p", "Effect · " + [call.namespace, call.function.name].filter(Boolean).join("::") + " / " + call.function.arity);
    }
    const limits = disclosure(section, "Execution limits");
    const list = add(limits, "dl");
    for (const [key, value] of Object.entries(phase.limits ?? {})) {
      add(list, "dt", key.replace(/[A-Z]/g, c => " " + c.toLowerCase()));
      add(list, "dd", value.toLocaleString());
    }
    const functions = data?.bindings?.functions ?? [];
    const bindings = disclosure(section, "Functions · " + functions.length);
    const search = add(bindings, "input");
    search.type = "search";
    search.placeholder = "Filter signatures";
    search.setAttribute("aria-label", "Filter " + name + " functions");
    const results = add(bindings, "div");
    const render = () => {
      const query = search.value.toLowerCase();
      const matches = functions.filter(f => (f.signature ?? f.name).toLowerCase().includes(query));
      results.replaceChildren();
      for (const f of matches.slice(0, 80)) {
        const signature = f.signature ?? f.name;
        const item = disclosure(results, signature.split(" -> ")[0]);
        add(item, "code", signature);
      }
      if (matches.length > 80) add(results, "p", "Showing 80 of " + matches.length + " · refine your search");
      if (!matches.length) add(results, "p", "No matching signatures");
    };
    bindings.ontoggle = () => { if (bindings.open) render(); };
    search.oninput = render;
    const types = data?.bindings?.customTypes ?? [];
    if (types.length) {
      const group = disclosure(section, "Types · " + types.length);
      for (const type of types) add(disclosure(group, type.displayName), "code", type.typeName);
    }
  }
}
