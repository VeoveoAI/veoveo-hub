"use strict";

(() => {
  const $ = id => document.getElementById(id);
  const element = (tag, text, className) => {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    if (className) node.className = className;
    return node;
  };
  const button = (label, action, className) => {
    const node = element("button", label, className);
    node.type = "button";
    node.addEventListener("click", action);
    return node;
  };
  const jsonBlock = (label, value) => {
    const details = element("details");
    details.append(element("summary", label));
    details.addEventListener("toggle", () => {
      if (details.open && details.childElementCount === 1) details.append(element("pre", JSON.stringify(value, null, 2)));
    });
    return details;
  };
  const isObject = value => value !== null && typeof value === "object" && !Array.isArray(value);
  const validDigest = value => typeof value === "string" && /^sha384:[a-f0-9]{96}$/.test(value);
  const kinds = {tools:"Tool",resources:"Resource",resource_templates:"Template",prompts:"Prompt",skills:"Skill"};
  const listNames = {tools:"tools",resources:"resources",resource_templates:"templates",prompts:"prompts",skills:"skills"};
  const rows = new Map();
  const slots = new Map();
  const entries = new Map();
  const pairNodes = new Map();
  const pairDependencies = new Map();
  const tabs = ["capabilities","contracts","ontology"];
  let tab = "capabilities";
  let epoch = null;
  let slotCount = 0;
  let profile = null;
  let stream = null;
  let streamToken = 0;
  let reconnectTimer = null;
  let retryDelay = 1000;
  let lastEvent = 0;
  let signedOut = false;
  let hiddenTimer = null;
  let paused = false;
  let preferredProvider = "";
  let selectedKey = null;
  let selectedJob = null;
  let entryPage = 0;
  let pairPage = 0;
  let graphPage = 0;
  let renderFrame = null;
  let detail = null;
  let detailToken = 0;
  let detailController = null;
  let auxiliaryController = null;
  let recordIntent = null;
  let graph = null;
  let graphController = null;
  let graphToken = 0;
  const MAX_LINE = 4 * 1024 * 1024 + 8192;
  const GRAPH_REFRESH_MS = 60000;
  const STALE_STREAM_MS = 20000;
  const ENTRY_PAGE_SIZE = 100;
  const PAIR_PAGE_SIZE = 24;
  const GRAPH_PAGE_SIZE = 12;
  const EVIDENCE_PAGE_SIZE = 8;

  const jobKey = job => JSON.stringify([job.surface, job.target.kind, job.target.server ?? null, job.target.link ?? null]);
  const rowKey = (job, id) => JSON.stringify([jobKey(job),id]);
  const sameProvider = (left,right) => left.job.target.kind === right.job.target.kind
    && left.job.target.server === right.job.target.server && left.job.target.link === right.job.target.link;
  const providerName = (job, id) => {
    if (job.target.kind === "local") return "Hub";
    if (job.target.kind === "provider") {
      if (job.surface === "resources" && (id.startsWith("ui://") || id.startsWith("skill://"))) {
        try { return new URL(id).hostname; } catch { return job.target.server; }
      }
      return job.target.server + (job.target.link ? " / " + job.target.link : "");
    }
    // A complete-list profile has an aggregate job. Names only group the display.
    // Reads always keep the exact job supplied by the host.
    if (job.surface === "tools" || job.surface === "prompts") return id.split("__")[0] || "Hub";
    const scheme = id.split(":",1)[0];
    if (scheme === "ui" || scheme === "skill") {
      try { return new URL(id.replace(/\{[^}]+\}/g,"field")).hostname; } catch { /* display the scheme */ }
    }
    return scheme || "Hub";
  };

  function setConnection(text, state = "") {
    $("connection").textContent = text;
    $("connection").dataset.state = state;
  }

  function clearDetailData() {
    detailToken++;
    detailController?.abort();
    auxiliaryController?.abort();
    detailController = null;
    auxiliaryController = null;
    detail = null;
  }

  function clearGraphData() {
    graphToken++;
    graphController?.abort();
    graphController = null;
    graph = null;
    graphPage = 0;
    $("graph-content").replaceChildren();
  }

  function clearCatalog(keepIntent = true) {
    epoch = null;
    slots.clear();
    rows.clear();
    slotCount = 0;
    profile = null;
    if (!keepIntent) { selectedKey = null; selectedJob = null; }
    if(renderFrame!==null){cancelAnimationFrame(renderFrame);renderFrame=null;}
    entryPage=0;pairPage=0;
    entries.clear();
    pairNodes.clear();
    pairDependencies.clear();
    $("entries").replaceChildren();
    $("pairs").replaceChildren();
    $("profile").replaceChildren();
    delete $("profile").dataset.digest;
    $("profile").hidden=true;
    $("detail").replaceChildren();
    $("pair-count").textContent="";
    $("coverage").textContent="";
    $("coverage").removeAttribute("title");
    $("coverage-gaps").replaceChildren();
    $("coverage-gaps").hidden=true;
    $("inventory-count").textContent="";
    $("provider").replaceChildren(new Option("All providers",""));
    clearDetailData();
    clearGraphData();
    if (!keepIntent) recordIntent = null;
    render();
  }

  function signOut() {
    signedOut = true;
    streamToken++;
    stream?.abort();
    clearTimeout(reconnectTimer);
    preferredProvider="";
    $("search").value="";
    $("kind").value="";
    clearCatalog(false);
    $("hub-account")?.replaceChildren();
    $("record").value = "";
    $("selected-description").hidden=true;
    history.replaceState(null,"","/catalog");
    setConnection("Your browser session ended. Sign in to reopen the catalog.", "denied");
    $("retry").textContent = "Sign in";
    $("retry").onclick = () => window.location.assign("/catalog");
  }

  function retryStream(reason) {
    if (signedOut) return;
    streamToken++;
    stream?.abort();
    clearTimeout(reconnectTimer);
    clearCatalog();
    setConnection(reason, "unavailable");
    const delay = retryDelay;
    retryDelay = Math.min(retryDelay * 2, 10000);
    lastEvent=Date.now();
    reconnectTimer = setTimeout(startStream, delay);
  }

  function acceptEvent(message) {
    if (!isObject(message)) throw Error("Invalid catalog event");
    lastEvent = Date.now();
    if (message.type === "reset") {
      if (!validDigest(message.epoch) || !Number.isSafeInteger(message.slots) || message.slots < 0)
        throw Error("Invalid catalog reset");
      const changed = epoch !== message.epoch;
      if (changed) clearCatalog();
      epoch = message.epoch;
      slotCount = message.slots;
      profile = {versions:message.versions, capabilities:message.capabilities};
      setConnection("Discovering your current MCP profile…");
      retryDelay = 1000;
      render();
      return;
    }
    if (message.type === "closed") {
      signOut();
      return;
    }
    if (message.epoch !== epoch) return;
    if (message.type === "heartbeat") return;
    if (message.type !== "slot" || !Number.isSafeInteger(message.slot)
        || message.slot < 0 || message.slot >= slotCount || !Number.isSafeInteger(message.revision)
        || !Object.hasOwn(kinds,message.surface) || !["pending","complete","partial","unavailable"].includes(message.status)
        || !Array.isArray(message.items) || !Array.isArray(message.failures)) throw Error("Invalid catalog list event");
    const previous = slots.get(message.slot);
    if (previous && message.revision < previous.revision) return;
    const job = message.job ?? previous?.job;
    if (message.items.length && (!isObject(job) || !isObject(job.target) || job.surface !== message.surface))
      throw Error("Invalid catalog provider");
    const digests=new Map(message.items.map(item=>[item?.id,item?.digest]));
    slots.set(message.slot,{...message,job,digests});
    clearChangedRows(message.slot,previous);
    queueRender();
  }

  function queueRender(){
    if(renderFrame!==null)return;
    renderFrame=requestAnimationFrame(()=>{
      renderFrame=null;
      rebuildRows();
      render();
    });
  }

  function clearChangedRows(slotId,previous){
    const changed=new Set();
    for(const item of previous?.job?previous.items:[]){
      if(!isObject(item))continue;
      const key=rowKey(previous.job,item.id),row=rows.get(key);
      if(row?.slot===slotId&&!currentRow(row)){
        changed.add(key);
        rows.delete(key);
        entries.get(key)?.remove();entries.delete(key);
      }
    }
    if(detail?.row&&!currentRow(detail.row)){
      clearDetailData();
      detail={status:"checking"};
      renderDetail();
    }
    for(const [key,dependencies] of pairDependencies){
      if(dependencies.some(dependency=>changed.has(dependency))){
        pairNodes.get(key)?.remove();pairNodes.delete(key);pairDependencies.delete(key);
      }
    }
    if(graph && (graph.dependencies.some(dependency=>!currentRow(dependency))
      || slots.get(slotId)?.surface==="resource_templates" && slots.get(slotId).items.some(item=>
        isObject(item?.ontology)&&slots.get(slotId).job&&rowKey(slots.get(slotId).job,item.id)!==graph.dependencies[0].key
        &&matchesRecord(item.id,item.ontology,graph.record)))){
      clearGraphData();
      $("graph-status").textContent="Checking current description templates…";
    }
    updateCompanionLinks();
  }

  async function startStream() {
    if (signedOut) return;
    clearTimeout(reconnectTimer);
    reconnectTimer=null;
    if(document.hidden){paused=true;return;}
    paused=false;
    const token = ++streamToken;
    stream?.abort();
    stream = new AbortController();
    setConnection("Discovering your current MCP profile…");
    clearCatalog();
    lastEvent = Date.now();
    try {
      const response = await fetch("/catalog/stream",{method:"POST",credentials:"same-origin",
        cache:"no-store",redirect:"error",headers:{Accept:"application/x-ndjson"},signal:stream.signal});
      if (token !== streamToken) return;
      if (response.status === 401) { signOut(); return; }
      if (!response.ok || !response.body) throw Error("Catalog unavailable");
      const reader = response.body.getReader();
      const decoder = new TextDecoder("utf-8",{fatal:true});
      let buffer = "";
      try {
        while (token === streamToken) {
          const {value,done} = await reader.read();
          if (done) break;
          buffer += decoder.decode(value,{stream:true});
          let boundary;
          while ((boundary = buffer.indexOf("\n")) >= 0) {
            if(boundary>MAX_LINE)throw Error("Catalog event too large");
            const line = buffer.slice(0,boundary);
            buffer = buffer.slice(boundary + 1);
            if (line && token === streamToken) acceptEvent(JSON.parse(line));
          }
          if(buffer.length>MAX_LINE)throw Error("Catalog event too large");
        }
      } finally { reader.releaseLock(); }
      if (token === streamToken && !signedOut) retryStream("The live catalog disconnected. Reconnecting…");
    } catch {
      if (token === streamToken && !signedOut) retryStream("The live catalog is temporarily unavailable. Retrying…");
    }
  }

  function rebuildRows() {
    rows.clear();
    for (const [slotId,slot] of [...slots].sort(([a],[b])=>a-b)) {
      if (!slot.job) continue;
      for (const item of slot.items) {
        if (!isObject(item) || typeof item.id !== "string" || typeof item.label !== "string"
            || !validDigest(item.digest)) continue;
        const key = rowKey(slot.job,item.id);
        rows.set(key,{...item,key,slot:slotId,surface:slot.surface,job:slot.job,
          provider:providerName(slot.job,item.id)});
      }
    }
  }

  function coverage() {
    let complete=0, partial=0, unavailable=0, pending=slotCount-slots.size;
    const issues = [];
    for (const slot of slots.values()) {
      if (slot.status === "complete") complete++;
      else if (slot.status === "partial") partial++;
      else if (slot.status === "unavailable") unavailable++;
      else pending++;
      for (const failure of slot.failures) {
        if (!isObject(failure) || typeof failure.server !== "string") continue;
        issues.push(failure.server + " " + (listNames[failure.surface] ?? "list") + " "
          + (failure.code === "discovery_pending" ? "pending" : "unavailable"));
      }
    }
    if (!epoch) return;
    const counts = [
      rows.size + (rows.size === 1 ? " entry" : " entries"),
      complete + "/" + slotCount + " lists ready",
    ];
    if (pending) counts.push(pending+" waiting");
    if (partial) counts.push(partial+" partial");
    if (unavailable) counts.push(unavailable+" unavailable");
    $("coverage").textContent = counts.join(" · ");
    const distinct=[...new Set(issues)];
    $("coverage").title=distinct.join("\n");
    const gaps=$("coverage-gaps");
    gaps.replaceChildren(...distinct.slice(0,12).map(issue=>element("li",issue)));
    if(distinct.length>12)gaps.append(element("li",String(distinct.length-12)+" more pending or unavailable lists"));
    gaps.hidden=distinct.length===0;
    if (!pending && !partial && !unavailable) setConnection("Current catalog is ready");
    else if (pending) setConnection(rows.size?"Available entries are ready. Discovery continues in the background.":"Waiting for provider replies…");
    else setConnection("Some lists are partial or unavailable. Available entries can be opened now.","unavailable");
  }

  function syncProviderFilter() {
    const options = [...new Set([...rows.values()].map(row=>row.provider))].sort((a,b)=>a.localeCompare(b));
    const select = $("provider");
    const previous=preferredProvider || select.value;
    if (JSON.stringify([...select.options].slice(1).map(option=>option.value))===JSON.stringify(options)) return;
    select.replaceChildren(new Option("All providers",""),...options.map(value=>new Option(value,value)));
    select.value=options.includes(previous)?previous:"";
  }

  function filteredRows() {
    const query=$("search").value.trim().toLowerCase(), provider=$("provider").value, kind=$("kind").value;
    return [...rows.values()].filter(row => {
      if (tab==="contracts" && row.surface!=="tools" && !row.contract && !row.metadataKeys?.length && !row.metadataKeysTruncated) return false;
      return (!provider || row.provider===provider) && (!kind || row.surface===kind)
        && (!query || [row.id,row.label,row.description,row.provider,...(row.metadataKeys??[])].some(value=>String(value??"").toLowerCase().includes(query)));
    }).sort((a,b)=>a.provider.localeCompare(b.provider) || kinds[a.surface].localeCompare(kinds[b.surface]) || a.label.localeCompare(b.label) || a.id.localeCompare(b.id));
  }

  function pageOf(items,index,size){
    const last=Math.max(0,Math.ceil(items.length/size)-1);
    const page=Math.max(0,Math.min(index,last));
    return {page,last,items:items.slice(page*size,(page+1)*size),start:page*size};
  }
  function pageLabel(page,count){
    return count?String(page.start+1)+"–"+String(page.start+page.items.length)+" of "+count:"0";
  }
  function pageControls(prefix,page,count){
    $(prefix+"-pages").hidden=page.last===0;
    $(prefix+"-previous").disabled=page.page===0;
    $(prefix+"-next").disabled=page.page===page.last;
    $(prefix+"-range").textContent=pageLabel(page,count);
  }
  function renderList() {
    syncProviderFilter();
    const filtered=filteredRows(), list=$("entries");
    const focused=document.activeElement?.dataset?.row;
    const focusIndex=focused?filtered.findIndex(row=>row.key===focused):-1;
    if(focusIndex>=0)entryPage=Math.floor(focusIndex/ENTRY_PAGE_SIZE);
    const page=pageOf(filtered,entryPage,ENTRY_PAGE_SIZE);entryPage=page.page;
    pageControls("entry",page,filtered.length);
    const desired=new Set(page.items.map(row=>row.key));
    for (const [key,node] of entries) {
      if (!desired.has(key)) { node.remove(); entries.delete(key); }
    }
    page.items.forEach((row,index)=>{
      let node=entries.get(row.key);
      if (!node) {
        node=button("",()=>selectEntry(row.key),"entry");
        node.dataset.row=row.key;
        node.addEventListener("keydown",event=>{
          if(!["ArrowDown","ArrowUp","Home","End"].includes(event.key))return;
          event.preventDefault();
          const visible=[...list.querySelectorAll("button")], current=visible.indexOf(node);
          const next=event.key==="Home"?0:event.key==="End"?visible.length-1:current+(event.key==="ArrowDown"?1:-1);
          visible[Math.max(0,Math.min(visible.length-1,next))]?.focus();
        });
        entries.set(row.key,node);
      }
      const signature=JSON.stringify([tab,row.digest,row.provider,row.contract,Boolean(row.metric),Boolean(row.rhai),row.metadataKeys,row.metadataKeysTruncated]);
      if(node.dataset.digest!==signature){
        node.dataset.digest=signature;
        const head=element("span",undefined,"entry-head");
        head.append(element("span",row.label,"entry-label"),
          element("span",row.contract?"SDK contract":row.metric?"Metric":row.rhai?"Rhai tool":kinds[row.surface],"entry-kind"));
        node.replaceChildren(head,element("span",row.provider+" · "+row.id,"entry-provider"));
        if(row.description)node.append(element("span",row.description,"entry-about"));
        if(tab==="contracts"&&(row.metadataKeys?.length||row.metadataKeysTruncated)){
          const labels=[...(row.metadataKeys??[])];
          if(row.metadataKeysTruncated)labels.push("More keys in descriptor");
          node.append(element("span",labels.join(" · "),"entry-meta"));
        }
      }
      node.setAttribute("aria-current",String(selectedKey===row.key));
      if(list.children[index]!==node)list.insertBefore(node,list.children[index]??null);
    });
    if(focused && entries.has(focused) && document.activeElement!==entries.get(focused))entries.get(focused).focus({preventScroll:true});
    $("inventory-heading").textContent=tab==="contracts"?"Contracts and tool schemas":"Entries";
    $("inventory-count").textContent=String(filtered.length);
    $("empty-entries").hidden=filtered.length>0;
    $("empty-entries").textContent=rows.size?"No entries match these filters.":!epoch||listsPending()?"Waiting for available entries."
      :listsIncomplete()?"Some lists could not be read. Retry discovery.":"No entries are available.";
  }

  function renderProfile() {
    const box=$("profile");
    box.hidden=tab!=="contracts" || !profile;
    if (box.hidden) return;
    const digest=JSON.stringify(profile);
    if(box.dataset.digest===digest)return;
    box.dataset.digest=digest;
    const versions=Array.isArray(profile.versions)?profile.versions.join(", "):"Unavailable";
    const extensions=Object.keys(profile.capabilities?.extensions??{}).sort();
    box.replaceChildren(element("h3","MCP profile"),
      element("p","Protocol versions: "+versions,"fact"),
      element("p",extensions.length?"Advertised extensions: "+extensions.join(", "):"No extensions advertised","fact"),
      jsonBlock("Exact profile capabilities",profile.capabilities));
  }

  class ReadFailure extends Error {
    constructor(status){super("Catalog read failed");this.status=status;}
  }
  async function readData(path,input,signal) {
    const response=await fetch(path,{method:"POST",credentials:"same-origin",cache:"no-store",redirect:"error",
      headers:{"Content-Type":"application/json",Accept:"application/json"},body:JSON.stringify(input),
      signal:AbortSignal.any([signal,AbortSignal.timeout(45000)])});
    if(response.status===401){signOut();throw new ReadFailure(401);}
    if(!response.ok)throw new ReadFailure(response.status);
    return response.json();
  }
  function rowInput(row){return {epoch,job:row.job,id:row.id,digest:row.digest};}
  function currentRow(row){
    const slot=slots.get(row.slot);
    return Boolean(epoch&&slot?.job&&jobKey(slot.job)===jobKey(row.job)&&slot.digests.get(row.id)===row.digest);
  }

  function selectEntry(key, focus=false) {
    const row=rows.get(key);
    if(!row || !currentRow(row))return;
    clearDetailData();
    selectedKey=key;
    selectedJob=jobKey(row.job);
    const expected=epoch, token=++detailToken;
    detailController=new AbortController();
    detail={row,status:"loading"};
    renderList();
    renderDetail();
    if(focus)$("detail").focus({preventScroll:true});
    void (async()=>{
      try {
        const reply=await readData("/catalog/detail",rowInput(row),detailController.signal);
        if(token!==detailToken||expected!==epoch||!currentRow(row))return;
        if(reply.epoch!==expected||!isObject(reply.descriptor))throw new ReadFailure(409);
        detail={row,status:"ready",descriptor:reply.descriptor};
        renderDetail();
      } catch(failure) {
        if(token!==detailToken||expected!==epoch||signedOut)return;
        detail={row,status:"unavailable",reason:failure.status===409?"This entry changed. Wait for the current list or select it again.":"This descriptor is unavailable."};
        renderDetail();
      }
    })();
  }

  function reconcileDetail(){
    if(!selectedKey)return;
    const row=rows.get(selectedKey);
    if(!row||!currentRow(row)){
      const slot=[...slots.values()].find(item=>item.job&&jobKey(item.job)===selectedJob);
      const absent=epoch&&(slot?.status==="complete"||!listsIncomplete());
      if(absent){
        clearDetailData();
        selectedKey=null;selectedJob=null;
        renderDetail();
      }else if(detail?.status!=="checking"){
        clearDetailData();
        detail={status:"checking"};
        renderDetail();
      }
      return;
    }
    if(!detail || detail.row?.digest!==row.digest || detail.status==="checking")selectEntry(row.key);
  }

  function namedTool(name,row) {
    const target=rows.get(rowKey({...row.job,surface:"tools"},name));
    return target&&currentRow(target)?target:null;
  }
  function jumpTool(name,row) {
    const target=namedTool(name,row);
    if(!target)return;
    setTab("contracts");
    $("search").value=name;
    entryPage=0;
    $("provider").value="";
    preferredProvider="";
    $("kind").value="";
    selectEntry(target.key,true);
  }

  function relatedTool(label,name,row){
    const line=element("div",undefined,"contract-link");
    line.append(element("span",label));
    const action=button(name,()=>jumpTool(name,row));
    action.dataset.companion=name;
    action.disabled=!namedTool(name,row);
    const state=element("span","Unavailable in the current list");
    state.hidden=!action.disabled;
    line.append(action,state);
    return line;
  }
  function updateCompanionLinks(){
    if(detail?.status!=="ready"||!detail.row)return;
    for(const action of $("detail").querySelectorAll("button[data-companion]")){
      action.disabled=!namedTool(action.dataset.companion,detail.row);
      action.nextElementSibling.hidden=!action.disabled;
    }
  }

  function schemaRows(schema) {
    if(!isObject(schema))return {rows:[],truncated:false};
    const output=[];
    let truncated=false;
    const preview=value=>shorten(typeof value==="string"?value:JSON.stringify(value)??"",512);
    function localRef(ref){
      if(typeof ref!=="string"||!ref.startsWith("#/"))return null;
      let value=schema;
      for(const segment of ref.slice(2).split("/").map(part=>part.replace(/~1/g,"/").replace(/~0/g,"~"))){
        if(!isObject(value)||!Object.hasOwn(value,segment))return null;
        value=value[segment];
      }
      return isObject(value)?value:null;
    }
    function visit(node,path,required,depth,seen){
      if(output.length>=200||depth>8){truncated=true;return;}
      if(!isObject(node))return;
      let current=node, nextSeen=seen;
      if(typeof node.$ref==="string"){
        const target=localRef(node.$ref);
        if(target&&!seen.has(node.$ref)){
          nextSeen=new Set(seen);nextSeen.add(node.$ref);
          current={...target,...node};
        }
      }
      const type=Array.isArray(current.type)?current.type.filter(value=>typeof value==="string").slice(0,16).map(preview).join(" | ")
        :typeof current.type==="string"?preview(current.type):current.properties?"object":current.items?"array":typeof current.$ref==="string"?preview(current.$ref):"any";
      const constraints=[];
      if(typeof node.$ref==="string")constraints.push(preview(node.$ref));
      if(Object.hasOwn(current,"const"))constraints.push("Constant "+preview(current.const));
      if(Array.isArray(current.enum))constraints.push("Values "+current.enum.slice(0,12).map(preview).join(", ")+(current.enum.length>12?" …":""));
      if(Object.hasOwn(current,"default"))constraints.push("Default "+preview(current.default));
      for(const key of ["minimum","maximum","exclusiveMinimum","exclusiveMaximum","minLength","maxLength","minItems","maxItems","pattern","format"]){
        if(Object.hasOwn(current,key))constraints.push(key+" "+preview(current[key]));
      }
      if(current.additionalProperties===false)constraints.push("Closed object");
      if(path)output.push({path:preview(path),type,required,description:[typeof current.description==="string"?preview(current.description):"",...constraints].filter(Boolean).join(" · ")});
      const requiredFields=new Set(Array.isArray(current.required)?current.required:[]);
      if(isObject(current.properties))for(const [name,field] of Object.entries(current.properties)){
        if(output.length>=200){truncated=true;break;}
        visit(field,path?path+"."+name:name,requiredFields.has(name),depth+1,nextSeen);
      }
      if(isObject(current.items))visit(current.items,(path||"value")+"[]",null,depth+1,nextSeen);
      for(const kind of ["anyOf","oneOf","allOf"]){
        if(Array.isArray(current[kind]))for(const [index,variant] of current[kind].entries()){
          if(output.length>=200){truncated=true;break;}
          visit(variant,(path||"value")+" ("+kind+" "+(index+1)+")",null,depth+1,nextSeen);
        }
      }
    }
    visit(schema,"",null,0,new Set());
    if(!output.length)visit(schema,"value",null,0,new Set());
    return {rows:output,truncated};
  }

  function schemaPanel(title,schema) {
    const panel=element("section",undefined,"schema");
    panel.append(element("h3",title));
    if(!isObject(schema)){panel.append(element("p","No schema published.","empty"));return panel;}
    const scroller=element("div",undefined,"table-scroll");
    const table=element("table"),thead=element("thead"),tr=element("tr");
    for(const label of ["Field","Type","Required","Constraints and description"])tr.append(element("th",label));
    thead.append(tr);table.append(thead);
    const tbody=element("tbody");
    const summary=schemaRows(schema);
    for(const field of summary.rows){
      const line=element("tr");
      line.append(element("td",field.path),element("td",field.type,"type"),
        element("td",field.required===null?"—":field.required?"Yes":"No",field.required?"required":""),
        element("td",field.description||"—"));
      tbody.append(line);
    }
    table.append(tbody);scroller.append(table);panel.append(scroller);
    if(summary.truncated)panel.append(element("p","Field preview limited. Open the exact schema for all fields.","muted"));
    return panel;
  }

  function renderDetail() {
    const panel=$("detail");
    panel.replaceChildren();
    if(!detail){panel.append(element("p","Select an entry to read its current descriptor.","empty"));return;}
    if(detail.status==="checking"){panel.append(element("p",listsPending()||!epoch?"Checking current availability…":"This entry is currently unavailable. Retry discovery.","empty"));return;}
    const row=detail.row;
    if(!row)return;
    panel.append(element("h2",row.label),element("p",row.provider+" · "+kinds[row.surface],"fact"),element("p",row.id,"uri"));
    if(detail.status==="loading"){panel.append(element("p","Reading the current descriptor…","muted"));return;}
    if(detail.status==="unavailable"){
      panel.append(element("p",detail.reason,"empty"),button("Retry descriptor",()=>selectEntry(row.key)));
      return;
    }
    const descriptor=detail.descriptor;
    if(typeof descriptor.description==="string")panel.append(element("p",descriptor.description,"description"));
    if(row.surface==="tools"){
      panel.append(schemaPanel("Input schema",descriptor.inputSchema),schemaPanel("Output schema",descriptor.outputSchema));
      if(isObject(row.metric)){
        panel.append(element("h3","Metric computation"),element("p",row.metric.runtime,"uri"),
          relatedTool("Definition resolver",row.metric.definitionTool,row),
          relatedTool("Evidence reader",row.metric.evidenceTool,row));
      }
      if(isObject(row.rhai)){
        panel.append(element("h3","Rhai context"),element("p",row.rhai.resourceUri,"uri"),
          relatedTool("Validator",row.rhai.validationTool,row),
          button("Read context",()=>loadAuxiliary("rhai",row)));
      }
    }
    if(row.contract){
      panel.append(element("h3","SDK contract"),button("Read SDK declaration",()=>loadAuxiliary("contract",row)));
    }
    if(isObject(descriptor._meta))panel.append(jsonBlock("Descriptor extensions",descriptor._meta));
    panel.append(jsonBlock("Exact MCP descriptor",descriptor));
    if(detail.auxiliary){
      const auxiliary=detail.auxiliary;
      panel.append(element("h3",auxiliary.kind==="contract"?"SDK declaration":"Rhai context"));
      if(auxiliary.status==="loading")panel.append(element("p","Reading current data…","muted"));
      else if(auxiliary.status==="unavailable")panel.append(element("p","This resource is unavailable.","muted"));
      else {
        panel.append(element("p",auxiliary.uri,"uri"),element("pre",JSON.stringify(auxiliary.value,null,2)));
      }
    }
  }

  function loadAuxiliary(kind,row){
    if(!detail || detail.status!=="ready" || !currentRow(row))return;
    auxiliaryController?.abort();
    auxiliaryController=new AbortController();
    const token=detailToken, expected=epoch, controller=auxiliaryController;
    detail.auxiliary={kind,status:"loading"};renderDetail();
    void(async()=>{
      try{
        const reply=await readData("/catalog/"+kind,rowInput(row),controller.signal);
        if(token!==detailToken||expected!==epoch||controller.signal.aborted||!currentRow(row))return;
        if(reply.epoch!==expected)throw new ReadFailure(409);
        detail.auxiliary={kind,status:"ready",uri:reply.uri,value:kind==="contract"?reply.declaration:reply.context};
      }catch{
        if(token!==detailToken||expected!==epoch||controller.signal.aborted||signedOut)return;
        detail.auxiliary={kind,status:"unavailable"};
      }
      renderDetail();
    })();
  }

  function canonicalRecord(value){
    if(typeof value!=="string"||value.length>2048||!/^([a-z][a-z0-9+.-]*):\/\//.test(value)||/[?#{}\\]/.test(value))return null;
    try{
      const parsed=new URL(value),scheme=parsed.protocol.slice(0,-1);
      if(["http","https","ui","skill","file","ftp","data","javascript","mailto","ws","wss","blob"].includes(scheme)
        ||parsed.href!==value||!parsed.hostname||parsed.hostname.includes("%")||parsed.username||parsed.password||parsed.port
        ||/[\u0000-\u001f\u007f-\u009f\\]/.test(decodeURIComponent(value)))return null;
      return value;
    }catch{return null;}
  }

  // Select only among the actual listed scalar templates. The host validates
  // the full pair and performs expansion using the SDK on every read.
  function matchesRecord(template,marker,record){
    if(!canonicalRecord(record)||!isObject(marker)||marker.revision!==1||!isObject(marker.bindings))return false;
    const expected=template.split("/"),actual=record.split("/");
    if(expected.length!==actual.length)return false;
    const bindings=Object.values(marker.bindings);
    const used=new Set();
    for(let index=0;index<expected.length;index++){
      const variable=/^\{([^{}]+)\}$/.exec(expected[index]);
      if(variable){
        if(index<3||!actual[index]||!bindings.includes(variable[1])||used.has(variable[1]))return false;
        used.add(variable[1]);
      }else if(expected[index]!==actual[index])return false;
    }
    return used.size>0&&used.size===bindings.length;
  }
  function pairRows(){
    const pairs=[];
    for(const row of rows.values()){
      if(row.surface!=="resource_templates"||!isObject(row.ontology))continue;
      const target=rows.get(rowKey(row.job,row.ontology.descriptionTemplate));
      if(!target||!sameProvider(row,target))continue;
      pairs.push({...row,target});
    }
    return pairs.sort((a,b)=>a.provider.localeCompare(b.provider)||a.id.localeCompare(b.id));
  }
  function candidates(record){
    return pairRows().filter(pair=>matchesRecord(pair.id,pair.ontology,record));
  }
  function listsPending(){return slots.size<slotCount||[...slots.values()].some(slot=>slot.status==="pending");}
  function listsIncomplete(){return slots.size<slotCount||[...slots.values()].some(slot=>slot.status!=="complete");}

  function renderPairs(){
    const pairs=pairRows(),container=$("pairs");
    $("pair-count").textContent=String(pairs.length);
    $("empty-pairs").hidden=pairs.length>0;
    $("empty-pairs").textContent=listsPending()||!epoch?"Waiting for resource templates.":listsIncomplete()?"Some lists could not be read. Retry discovery.":"No description templates are available.";
    const page=pageOf(pairs,pairPage,PAIR_PAGE_SIZE);pairPage=page.page;
    pageControls("pair",page,pairs.length);
    const desired=new Set(page.items.map(pair=>pair.key));
    for(const [key,node] of pairNodes)if(!desired.has(key)){node.remove();pairNodes.delete(key);pairDependencies.delete(key);}
    page.items.forEach((pair,index)=>{
      let card=pairNodes.get(pair.key);
      if(!card){card=element("article",undefined,"pair");pairNodes.set(pair.key,card);}
      const records=[...rows.values()].filter(row=>row.surface==="resources"&&sameProvider(row,pair)
        &&matchesRecord(pair.id,pair.ontology,row.id)).sort((a,b)=>a.id.localeCompare(b.id));
      const visibleRecords=records.slice(0,12);
      const signature=JSON.stringify([pair.digest,pair.target.digest,records.length,visibleRecords.map(row=>row.digest)]);
      pairDependencies.set(pair.key,[pair.key,pair.target.key,...visibleRecords.map(row=>row.key)]);
      if(card.dataset.digest!==signature){
        card.dataset.digest=signature;
        const dl=element("dl");
        dl.append(element("dt","Record template"),element("dd",pair.id,"uri"),
          element("dt","Description template"),element("dd",pair.ontology.descriptionTemplate,"uri"),
          element("dt","Variable bindings"),element("dd",Object.entries(pair.ontology.bindings??{}).map(([to,from])=>from+" → "+to).join(", "),"uri"));
        card.replaceChildren(element("h3",pair.label),element("p",pair.provider,"fact"),dl);
        if(records.length){
          const section=element("div",undefined,"pair-records");
          section.append(element("h4","Listed records"));
          for(const row of visibleRecords)section.append(button(row.id,()=>openRecord(row.id),"record-button"));
          if(records.length>visibleRecords.length)section.append(element("p",String(records.length-visibleRecords.length)+" more listed records. Find their URIs in Capabilities.","muted"));
          card.append(section);
        }
      }
      if(container.children[index]!==card)container.insertBefore(card,container.children[index]??null);
    });
  }

  function fragmentRecord(){
    const match=/^#record=(.+)$/.exec(window.location.hash);
    if(!match)return null;
    try{
      const decoded=decodeURIComponent(match[1]);
      return encodeURIComponent(decoded)===match[1]?canonicalRecord(decoded):null;
    }catch{return null;}
  }
  function openRecord(value,push=true){
    const record=canonicalRecord(value.trim());
    if(!record){
      $("selected-description").hidden=false;
      clearGraphData();recordIntent=null;
      $("graph-uri").textContent="";
      $("graph-status").textContent="Enter a canonical native record URI.";
      return;
    }
    if(recordIntent!==record)clearGraphData();
    recordIntent=record;
    $("record").value=record;
    setTab("ontology");
    if(push&&fragmentRecord()!==record)history.pushState(null,"","/catalog#record="+encodeURIComponent(record));
    maybeDescribe();
  }
  function backToPairs(push=true){
    recordIntent=null;clearGraphData();
    $("selected-description").hidden=true;
    $("record").value="";
    if(push&&window.location.hash)history.pushState(null,"","/catalog");
  }

  function maybeDescribe(force=false){
    if(tab!=="ontology"||!recordIntent)return;
    const record=recordIntent, matches=candidates(record);
    $("selected-description").hidden=false;
    $("graph-uri").textContent=record;
    if(!epoch||matches.length!==1){
      clearGraphData();
      $("graph-status").textContent=matches.length>1?"More than one description template matches. Select a record with a unique template."
        :!epoch||listsPending()?"Waiting for a matching available template…":listsIncomplete()?"Some templates could not be checked. Retry discovery.":"No available description template matches this record.";
      return;
    }
    const pair=matches[0];
    const identity=JSON.stringify([jobKey(pair.job),pair.id,pair.digest,pair.target.digest,record]);
    if(graph?.identity!==identity)clearGraphData();
    if(document.hidden||graph?.pending)return;
    if(graph && !force)return;
    const expected=epoch,token=++graphToken;
    const controller=new AbortController();
    graphController=controller;
    graph={...graph,identity,record,dependencies:[pair,pair.target],pending:true};
    $("graph-status").textContent=graph.document?"Checking current access…":"Reading the current record description…";
    void(async()=>{
      try{
        const reply=await readData("/catalog/description",{epoch:expected,job:pair.job,record},controller.signal);
        if(token!==graphToken||epoch!==expected||recordIntent!==record||controller.signal.aborted)return;
        if(reply.epoch!==expected||reply.record!==record||!isObject(reply.description))throw new ReadFailure(409);
        const same=JSON.stringify(graph.document)===JSON.stringify(reply.description);
        graph={identity,record,dependencies:[pair,pair.target],pending:false,document:reply.description,checked:Date.now()};
        $("graph-status").textContent="Description checked just now. Related records are mentions until opened separately.";
        if(!same)renderGraph(reply.description);
      }catch{
        if(token!==graphToken||epoch!==expected||controller.signal.aborted||signedOut)return;
        graph={identity,record,dependencies:[pair,pair.target],pending:false,checked:Date.now()};
        $("graph-content").replaceChildren();
        $("graph-status").textContent="The description or its evidence is unavailable. Retry to check current access.";
        $("graph-content").append(button("Retry description",()=>maybeDescribe(true)));
      }
    })();
  }

  const RDF_SOURCE="http://purl.org/dc/terms/isReferencedBy";
  const SVG="http://www.w3.org/2000/svg";
  const svgElement=(tag,attrs={},text)=>{
    const node=document.createElementNS(SVG,tag);
    for(const [name,value] of Object.entries(attrs))node.setAttribute(name,String(value));
    if(text!==undefined)node.textContent=text;
    return node;
  };
  const lastTerm=value=>typeof value==="string"?value.split(/[#/]/).filter(Boolean).at(-1)||value:"";
  const shorten=(value,length)=>value.length>length?value.slice(0,length-1)+"…":value;
  function graphEdges(document){
    const edges=[];
    for(const [predicate,nodes] of Object.entries(document)){
      if(predicate.startsWith("@")||!Array.isArray(nodes))continue;
      for(const node of nodes)if(isObject(node)&&typeof node["@id"]==="string")edges.push({predicate,node,reverse:false});
    }
    for(const [predicate,nodes] of Object.entries(document["@reverse"]??{})){
      if(!Array.isArray(nodes))continue;
      for(const node of nodes)if(isObject(node)&&typeof node["@id"]==="string")edges.push({predicate,node,reverse:true});
    }
    return edges;
  }
  function svgNode(parent,record,x,y,category){
    const group=svgElement("g",{class:"graph-node "+category,transform:"translate("+x+" "+y+")"});
    group.append(svgElement("rect",{width:184,height:62,rx:9}),
      svgElement("title",{},record["@id"]),
      svgElement("text",{x:10,y:23},shorten(lastTerm(record["@id"]),25)),
      svgElement("text",{class:"node-type",x:10,y:44},shorten((record["@type"]??[]).map(lastTerm).join(", ")||(category==="evidence"?"Evidence reference":"Related record"),28)));
    if(category!=="root"){
      group.setAttribute("role","button");group.setAttribute("tabindex","0");
      group.setAttribute("aria-label","Open description for "+record["@id"]);
      group.addEventListener("click",()=>openRecord(record["@id"]));
      group.addEventListener("keydown",event=>{if(event.key==="Enter"||event.key===" "){event.preventDefault();openRecord(record["@id"]);}});
    }
    parent.append(group);return group;
  }
  function edgeLine(parent,x1,y1,x2,y2,predicate,evidence=false){
    const group=svgElement("g");
    group.append(svgElement("title",{},predicate),
      svgElement("path",{class:"graph-edge"+(evidence?" evidence":""),d:"M "+x1+" "+y1+" C "+((x1+x2)/2)+" "+y1+", "+((x1+x2)/2)+" "+y2+", "+x2+" "+y2,
        "marker-end":evidence?"url(#evidence-arrow)":"url(#relation-arrow)"}),
      svgElement("text",{class:"edge-text",x:(x1+x2)/2,y:(y1+y2)/2-8,"text-anchor":"middle"},shorten(lastTerm(predicate),23)));
    parent.append(group);
  }
  function evidenceRefs(node){
    return Array.isArray(node[RDF_SOURCE])?node[RDF_SOURCE].filter(ref=>isObject(ref)&&typeof ref["@id"]==="string"):[];
  }
  function relationControls(page,count,move){
    const controls=element("div",undefined,"pagination");
    function advance(delta){
      const replacement=move(delta);
      const buttons=replacement?.querySelectorAll("button");
      if(buttons?.length)(buttons[delta<0?0:1].disabled?buttons[delta<0?1:0]:buttons[delta<0?0:1]).focus({preventScroll:true});
    }
    const previous=button("Previous",()=>advance(-1)),next=button("Next",()=>advance(1));
    previous.disabled=page.page===0;next.disabled=page.page===page.last;
    controls.append(previous,element("span",pageLabel(page,count),"fact"),next);
    return controls;
  }
  function evidenceList(edge){
    const refs=evidenceRefs(edge.node),section=element("div",undefined,"evidence-list");
    let index=0;
    const show=()=>{
      const page=pageOf(refs,index,EVIDENCE_PAGE_SIZE);index=page.page;
      section.replaceChildren(element("p","Evidence references from "+edge.node["@id"],"fact"),element("p",RDF_SOURCE,"uri"));
      for(const ref of page.items)section.append(button(ref["@id"],()=>openRecord(ref["@id"])));
      if(page.last){
        const controls=relationControls(page,refs.length,delta=>{index+=delta;return show();});
        section.append(controls);
        return controls;
      }
    };
    if(refs.length)show();
    return section;
  }
  function renderGraph(documentValue){
    const panel=$("graph-content"),allEdges=graphEdges(documentValue),canvas=element("div",undefined,"graph-canvas");
    const page=pageOf(allEdges,graphPage,GRAPH_PAGE_SIZE);graphPage=page.page;
    const edges=page.items;
    let nextY=25;
    const layout=edges.map(edge=>{
      const refs=evidenceRefs(edge.node).slice(0,EVIDENCE_PAGE_SIZE);
      const height=Math.max(90,refs.length*76);
      const position={...edge,refs,y:nextY+height/2-31,top:nextY};nextY+=height;return position;
    });
    const height=Math.max(160,nextY+20),rootY=height/2-31;
    const reverse=layout.some(edge=>edge.reverse), direct=layout.some(edge=>!edge.reverse);
    const reverseEvidence=layout.some(edge=>edge.reverse&&edge.refs.length), directEvidence=layout.some(edge=>!edge.reverse&&edge.refs.length);
    const rootX=20+(reverse?300:0)+(reverseEvidence?300:0);
    const width=rootX+204+(direct?300:0)+(directEvidence?300:0);
    const svg=svgElement("svg",{viewBox:"0 0 "+width+" "+height,width,height,role:"group","aria-label":"Directed ontology relationships"});
    svg.append(svgElement("title",{},"Selected record and its relationships"),
      svgElement("desc",{},"Arrows point from subject to object. Dashed arrows reference evidence. Use the relationship list for full identifiers."));
    const defs=svgElement("defs");
    for(const [id,category] of [["relation-arrow",""],["evidence-arrow"," evidence"]]){
      const marker=svgElement("marker",{id,viewBox:"0 0 10 10",refX:9,refY:5,markerWidth:6,markerHeight:6,orient:"auto-start-reverse"});
      marker.append(svgElement("path",{class:"graph-arrow"+category,d:"M 0 0 L 10 5 L 0 10 z"}));defs.append(marker);
    }
    svg.append(defs);
    const lines=svgElement("g"),nodes=svgElement("g");
    svg.append(lines,nodes);
    svgNode(nodes,documentValue,rootX,rootY,"root");
    for(const edge of layout){
      const x=edge.reverse?rootX-300:rootX+300,y=edge.y;
      if(edge.reverse)edgeLine(lines,x+184,y+31,rootX,rootY+31,edge.predicate);
      else edgeLine(lines,rootX+184,rootY+31,x,y+31,edge.predicate);
      svgNode(nodes,edge.node,x,y,"related");
      edge.refs.forEach((ref,index)=>{
        const refX=edge.reverse?rootX-600:rootX+600,refY=edge.top+index*76;
        edgeLine(lines,edge.reverse?x:x+184,y+31,edge.reverse?refX+184:refX,refY+31,RDF_SOURCE,true);
        svgNode(nodes,ref,refX,refY,"evidence");
      });
    }
    canvas.append(svg);
    const facts=element("section",undefined,"facts");facts.append(element("h3","Types and relationships"));
    facts.append(element("p",(documentValue["@type"]??[]).join(" · "),"uri"));
    if(!edges.length)facts.append(element("p","No relationships are present in this description.","muted"));
    if(page.last)facts.append(element("p","Showing relationships "+pageLabel(page,allEdges.length)+". Use the graph controls to see further relationships.","muted"));
    for(const edge of edges){
      const fact=element("article");
      const subject=edge.reverse?edge.node["@id"]:documentValue["@id"];
      const object=edge.reverse?documentValue["@id"]:edge.node["@id"];
      fact.append(element("p",subject+" → "+object,"relation"),element("p",edge.predicate,"uri"),
        element("p","Related record mention · "+(edge.node["@type"]??[]).join(" · "),"fact"),
        button(edge.node["@id"],()=>openRecord(edge.node["@id"])));
      const refs=evidenceRefs(edge.node);
      if(refs.length){
        if(refs.length>EVIDENCE_PAGE_SIZE)fact.append(element("p","The graph shows the first "+EVIDENCE_PAGE_SIZE+" evidence references. All "+refs.length+" are available below.","muted"));
        fact.append(evidenceList(edge));
      }
      facts.append(fact);
    }
    const parts=[];
    const controls=page.last?relationControls(page,allEdges.length,delta=>{graphPage+=delta;return renderGraph(documentValue);}):null;
    if(controls)parts.push(controls);
    parts.push(canvas,facts,jsonBlock("Original JSON-LD",documentValue));
    panel.replaceChildren(...parts);
    return controls;
  }

  function setTab(next){
    if(!tabs.includes(next))return;
    if(tab==="ontology"&&next!=="ontology"&&graph?.pending)clearGraphData();
    tab=next;
    for(const name of tabs){
      const control=$("tab-"+name),active=name===tab;
      control.setAttribute("aria-selected",String(active));control.tabIndex=active?0:-1;
    }
    $("inventory").hidden=tab==="ontology";
    $("inventory").setAttribute("aria-labelledby","tab-"+tab);
    $("ontology").hidden=tab!=="ontology";
    if(tab==="contracts")$("kind").value="";
    entryPage=0;
    if(tab!=="ontology"){
      renderList();
      reconcileDetail();
      renderDetail();
    }
    renderProfile();
    if(tab==="ontology"){
      renderPairs();
      maybeDescribe(Boolean(graph?.document&&Date.now()-(graph.checked??0)>5000));
    }
  }

  function render(){
    coverage();
    if(tab!=="ontology"){
      renderList();renderProfile();reconcileDetail();
      if(!detail)renderDetail();else if(detail.status==="checking")renderDetail();
      updateCompanionLinks();
    }else{
      // Hidden descriptors do not remain visible after a list invalidation.
      if(detail?.row && !currentRow(detail.row)){
        clearDetailData();
        detail={status:"checking"};
        renderDetail();
      }
      renderPairs();maybeDescribe();
    }
  }

  for(const name of tabs){
    const control=$("tab-"+name);
    control.addEventListener("click",()=>setTab(name));
    control.addEventListener("keydown",event=>{
      if(!["ArrowLeft","ArrowRight","Home","End"].includes(event.key))return;
      event.preventDefault();
      const index=tabs.indexOf(name);
      const target=event.key==="Home"?tabs[0]:event.key==="End"?tabs.at(-1):tabs[(index+(event.key==="ArrowRight"?1:tabs.length-1))%tabs.length];
      setTab(target);$("tab-"+target).focus();
    });
  }
  for(const id of ["search","provider","kind"])$(id).addEventListener(id==="search"?"input":"change",()=>{
    if(id==="provider")preferredProvider=$("provider").value;
    entryPage=0;
    renderList();
  });
  for(const [prefix,move] of [["entry",delta=>{entryPage+=delta;renderList();}],["pair",delta=>{pairPage+=delta;renderPairs();}]]){
    $(prefix+"-previous").addEventListener("click",()=>move(-1));
    $(prefix+"-next").addEventListener("click",()=>move(1));
  }
  $("retry").addEventListener("click",()=>{if(!signedOut){retryDelay=1000;void startStream();}});
  $("open-record").addEventListener("click",()=>openRecord($("record").value));
  $("record").addEventListener("keydown",event=>{if(event.key==="Enter")openRecord($("record").value);});
  $("back-pairs").addEventListener("click",()=>{backToPairs();$("record").focus();});
  window.addEventListener("hashchange",()=>{const record=fragmentRecord();if(record)openRecord(record,false);else backToPairs(false);});
  function revalidateVisible(){
    if(signedOut||document.hidden)return;
    if(Date.now()-lastEvent>STALE_STREAM_MS){retryStream("The live catalog needs to reconnect.");return;}
    if(tab==="ontology"&&recordIntent){
      if(!graph)maybeDescribe();
      else if(graph.document&&!graph.pending&&Date.now()-(graph.checked??0)>5000)maybeDescribe(true);
    }
  }
  window.addEventListener("focus",revalidateVisible);
  document.addEventListener("visibilitychange",()=>{
    clearTimeout(hiddenTimer);
    if(document.hidden){
      hiddenTimer=setTimeout(()=>{
        if(!document.hidden||signedOut)return;
        paused=true;streamToken++;stream?.abort();clearTimeout(reconnectTimer);
        clearCatalog();setConnection("Catalog paused while this tab is hidden.");
      },30000);
      return;
    }
    if(paused){void startStream();return;}
    if(renderFrame!==null){cancelAnimationFrame(renderFrame);renderFrame=null;rebuildRows();render();}
    revalidateVisible();
  });
  setInterval(()=>{
    if(signedOut||document.hidden)return;
    if(Date.now()-lastEvent>STALE_STREAM_MS){retryStream("The live catalog needs to reconnect.");return;}
    if(tab==="ontology"&&recordIntent&&graph?.document&&!graph.pending&&Date.now()-(graph.checked??0)>=GRAPH_REFRESH_MS)maybeDescribe(true);
  },5000);
  window.addEventListener("pagehide",()=>{
    streamToken++;stream?.abort();clearTimeout(reconnectTimer);clearTimeout(hiddenTimer);clearCatalog();
  });
  window.addEventListener("pageshow",event=>{
    if(event.persisted&&!signedOut){recordIntent=fragmentRecord();if(recordIntent){$("record").value=recordIntent;setTab("ontology");}void startStream();}
  });
  const initial=fragmentRecord();
  if(initial){recordIntent=initial;$("record").value=initial;setTab("ontology");}
  void startStream();
})();
