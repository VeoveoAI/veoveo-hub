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
  const counted = (count,singular,plural=singular+"s")=>count+" "+(count===1?singular:plural);
  const isObject = value => value !== null && typeof value === "object" && !Array.isArray(value);
  const validDigest = value => typeof value === "string" && /^sha384:[a-f0-9]{96}$/.test(value);
  const kinds = {tools:"Tool",resources:"Resource",resource_templates:"Template",prompts:"Prompt",skills:"Skill"};
  const listNames = {tools:"tools",resources:"resources",resource_templates:"templates",prompts:"prompts",skills:"skills"};
  const rows = new Map();
  const slots = new Map();
  const entries = new Map();
  const pairNodes = new Map();
  const pairDependencies = new Map();
  const providerCards = new Map(), contractCards = new Map(), contractHeadings = new Map();
  let contractFilter = null, classViewport = null, recordViewport = null;
  let recordTrail = [], recordTrailIndex = -1;
  let classFocus = "", classSignature = "", classPage = 0, declarationEdgePage = 0, providerPage = 0, preferredClassProvider = "";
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
    graphPage = 0;recordViewport?.observer?.disconnect();recordViewport=null;
    $("graph-content").replaceChildren();$("graph-heading").textContent="Record description";
  }

  function clearCatalog(keepIntent = true) {
    epoch = null;
    slots.clear();
    rows.clear();
    slotCount = 0;
    profile = null;
    if (!keepIntent) { selectedKey = null; selectedJob = null; contractFilter=null;recordTrail=[];recordTrailIndex=-1; }
    if(renderFrame!==null){cancelAnimationFrame(renderFrame);renderFrame=null;}
    entryPage=0;pairPage=0;providerPage=0;
    entries.clear();
    pairNodes.clear();
    pairDependencies.clear();
    $("entries").replaceChildren();
    $("pairs").replaceChildren();
    providerCards.clear();$("provider-cards").replaceChildren();$("provider-count").textContent="";
    contractCards.clear();contractHeadings.clear();$("contract-cards").replaceChildren();$("contract-count").textContent="";
    clearClassOverview();
    $("ontology-app-links").replaceChildren();
    delete $("ontology-app-links").dataset.digest;
    $("ontology-apps").hidden=true;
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
    $("record").value = "";$("graph-uri").textContent="";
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
      clearCatalog();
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
    if(changed.size){
      if(previous?.surface==="resource_templates")clearClassOverview();
      renderProviders();renderContracts();refreshGraphPresentation();
    }
    updateCompanionLinks();
    if([previous,slots.get(slotId)].some(slot=>slot?.items.some(item=>item.app||item.appTarget)))updateAppLinks();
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
    if (preferredProvider && epoch && !listsIncomplete() && !options.includes(preferredProvider)) preferredProvider="";
    const previous=preferredProvider || select.value;
    if (JSON.stringify([...select.options].slice(1).map(option=>option.value))===JSON.stringify(options)) return;
    select.replaceChildren(new Option("All providers",""),...options.map(value=>new Option(value,value)));
    select.value=options.includes(previous)?previous:"";
  }

  function browseProvider(provider,kind=""){
    selectedKey=null;selectedJob=null;clearDetailData();contractFilter=null;
    preferredProvider=provider;syncProviderFilter();$("provider").value=provider;$("kind").value=kind;
    $("search").value="";entryPage=0;renderList();renderDetail();
    $("search").focus({preventScroll:true});
  }
  function filtersActive(){return Boolean($("provider").value||$("kind").value||$("search").value);}
  function currentRows(){return [...rows.values()].filter(currentRow);}
  function providerGroups(){
    const groups=new Map();
    for(const row of currentRows()){
      const group=groups.get(row.provider)??{counts:new Map(),jobs:[],rows:[]};
      group.counts.set(row.surface,(group.counts.get(row.surface)??0)+1);
      if(!group.jobs.some(job=>sameProvider({job},{job:row.job})))group.jobs.push(row.job);
      group.rows.push(row);groups.set(row.provider,group);
    }
    return groups;
  }
  function providerCountKnown(group,kind){
    if(!listsIncomplete())return true;
    const complete=[...slots.values()].filter(slot=>slot.surface===kind&&slot.status==="complete"&&slot.job);
    return complete.some(slot=>slot.job.target.kind==="aggregate")||
      group.jobs.length>0&&group.jobs.every(job=>complete.some(slot=>sameProvider({job},{job:slot.job})));
  }
  function renderProviders(){
    const overview=$("provider-overview");
    const filtered=filtersActive();
    overview.hidden=tab!=="capabilities"||Boolean(selectedKey)||filtered;
    $("back-providers").hidden=tab!=="capabilities"||(!selectedKey&&!filtered);
    if(overview.hidden){providerCards.clear();$("provider-cards").replaceChildren();$("provider-count").textContent="";return;}
    const groups=providerGroups(),providers=[...groups.keys()].sort((a,b)=>a.localeCompare(b));
    const largest=Math.max(1,...[...groups.values()].map(group=>group.rows.length));
    $("provider-count").textContent=providers.length+(providers.length===1?" provider":" providers")+(listsIncomplete()?" seen so far":"");
    const focused=document.activeElement?.dataset?.provider;
    if(focused&&providers.includes(focused))providerPage=Math.floor(providers.indexOf(focused)/24);
    const page=pageOf(providers,providerPage,24);providerPage=page.page;pageControls("provider",page,providers.length);
    const desired=new Set(page.items);
    for(const [name,card] of providerCards)if(!desired.has(name)){card.remove();providerCards.delete(name);}
    page.items.forEach((name,index)=>{
      const group=groups.get(name);let card=providerCards.get(name);
      if(!card){
        card=element("article",undefined,"provider-card");
        const identity=element("div",undefined,"provider-identity"),title=button(name,()=>browseProvider(name),"provider-title");title.dataset.provider=name;
        identity.append(title,element("p","","provider-total"),element("p","","provider-examples"));
        const breakdown=element("div",undefined,"provider-breakdown"),bar=svgElement("svg",{viewBox:"0 0 1000 12",preserveAspectRatio:"none",class:"provider-bar",role:"img"});
        breakdown.append(bar);
        const controls=element("div",undefined,"provider-kinds");
        for(const kind of Object.keys(kinds)){
          const control=button("",()=>browseProvider(name,kind),"kind-control kind-"+kind);
          control.dataset.kind=kind;control.dataset.provider=name;controls.append(control);
        }
        breakdown.append(controls);card.append(identity,breakdown);providerCards.set(name,card);
      }
      const total=group.rows.length,bar=card.querySelector("svg");
      card.querySelector(".provider-total").textContent=total+(listsIncomplete()?" visible so far":" available entries");
      const examples=group.rows.filter(row=>row.surface==="tools").slice(0,3).map(row=>row.label);
      if(!examples.length)examples.push(...group.rows.slice(0,3).map(row=>row.label));
      card.querySelector(".provider-examples").textContent=examples.join(" · ");
      const segments=[],description=[];
      let x=0;
      for(const control of card.querySelectorAll("button[data-kind]")){
        const kind=control.dataset.kind,count=group.counts.get(kind)??0,known=providerCountKnown(group,kind);
        const label=listNames[kind],status=known?String(count):count?count+"+":"—";
        const text=label[0].toUpperCase()+label.slice(1)+" · "+status;if(control.textContent!==text)control.textContent=text;
        control.disabled=count===0;control.title=known?"Available entries":"Discovery incomplete";
        if(count){
          const width=count/largest*1000;
          segments.push(svgElement("rect",{x,y:0,width,height:12,class:"kind-"+kind}));x+=width;
          description.push(label+" "+count);
        }
      }
      const distribution=description.join(", ")+" · largest visible provider "+largest;
      if(bar.dataset.digest!==distribution){bar.dataset.digest=distribution;bar.replaceChildren(...segments);bar.setAttribute("aria-label","Visible distribution: "+distribution);}
      const cards=$("provider-cards");if(cards.children[index]!==card)cards.insertBefore(card,cards.children[index]??null);
    });
  }

  const contractEligible=row=>row.surface==="tools"||row.contract||row.metadataKeys?.length||row.metadataKeysTruncated;
  const contractGroupKey=group=>JSON.stringify([group.kind,group.id??null]);
  function contractMatches(row,group){
    if(!group)return contractEligible(row);
    if(group.kind==="tools")return row.surface==="tools";
    if(group.kind==="sdk")return row.contract;
    return row.metadataKeys?.includes(group.id);
  }
  function extensionLabel(key){
    const label=key.split(/[/:]/).filter(Boolean).at(-1)||key;
    return label.charAt(0).toUpperCase()+label.slice(1).replaceAll("-"," ");
  }
  function contractGroups(){
    const groups=new Map(),advertised=Object.keys(profile?.capabilities?.extensions??{});
    const attach=(kind,id,label)=>{
      const group={kind,id,label,advertised:kind==="extension",rows:[]},key=contractGroupKey(group);
      if(!groups.has(key))groups.set(key,group);return groups.get(key);
    };
    for(const id of advertised)attach("extension",id,extensionLabel(id));
    for(const row of currentRows()){
      if(row.surface==="tools")attach("tools",null,"Tool schemas").rows.push(row);
      if(row.contract)attach("sdk",null,"SDK declarations").rows.push(row);
      for(const id of row.metadataKeys??[])if(typeof id==="string")attach(advertised.includes(id)?"extension":"metadata",id,extensionLabel(id)).rows.push(row);
    }
    const order=["extension","sdk","tools","metadata"];
    return [...groups.values()].sort((a,b)=>order.indexOf(a.kind)-order.indexOf(b.kind)||a.label.localeCompare(b.label)||String(a.id).localeCompare(String(b.id)));
  }
  function browseContract(group,provider=""){
    selectedKey=null;selectedJob=null;clearDetailData();
    contractFilter=group?{kind:group.kind,id:group.id,label:group.label}:null;
    preferredProvider=provider;syncProviderFilter();$("provider").value=provider;$("kind").value="";$("search").value="";
    entryPage=0;renderList();renderDetail();$("search").focus({preventScroll:true});
  }
  function renderContracts(){
    const overview=$("contract-overview"),filtered=filtersActive()||Boolean(contractFilter);
    overview.hidden=tab!=="contracts"||Boolean(selectedKey)||filtered;
    $("back-contracts").hidden=tab!=="contracts"||(!selectedKey&&!filtered);
    if(overview.hidden){contractCards.clear();contractHeadings.clear();$("contract-cards").replaceChildren();$("contract-count").textContent="";return;}
    const groups=contractGroups(),keys=new Set(groups.map(contractGroupKey));
    $("contract-count").textContent=counted(groups.filter(group=>group.kind==="extension").length,"advertised extension")+" · "+counted(groups.filter(group=>group.kind==="metadata").length,"other descriptor key")+(listsIncomplete()?" seen so far":"");
    for(const [key,card] of contractCards)if(!keys.has(key)){card.remove();contractCards.delete(key);}
    const visibleKinds=new Set(groups.map(group=>group.kind)),sectionNames={extension:"Advertised extensions",sdk:"SDK declarations",tools:"Tool schemas",metadata:"Other descriptor keys"};
    for(const [kind,heading] of contractHeadings)if(!visibleKinds.has(kind)){heading.remove();contractHeadings.delete(kind);}
    let position=0,previousKind=null;
    groups.forEach(group=>{
      const cards=$("contract-cards");
      if(group.kind!==previousKind){
        let heading=contractHeadings.get(group.kind);
        if(!heading){heading=element("h3",sectionNames[group.kind],"contract-section-heading");contractHeadings.set(group.kind,heading);}
        if(cards.children[position]!==heading)cards.insertBefore(heading,cards.children[position]??null);
        position++;previousKind=group.kind;
      }
      const key=contractGroupKey(group),signature=JSON.stringify([group.advertised,listsIncomplete(),group.rows.map(row=>[row.key,row.digest])]);
      let card=contractCards.get(key);
      if(!card){card=element("article",undefined,"contract-card");contractCards.set(key,card);}
      if(card.dataset.digest!==signature){
        card.dataset.digest=signature;
        const active=document.activeElement?.dataset?.contractGroup===key?document.activeElement:null,focused=active?.dataset?.contractProvider;
        const title=button(group.label,()=>browseContract(group),"provider-title");title.disabled=!group.rows.length;title.dataset.contractGroup=key;
        const identity=element("div",undefined,"provider-identity");
        identity.append(title);
        if(group.id)identity.append(element("p",group.id,"extension-id"));
        const providers=new Map();
        for(const row of group.rows)providers.set(row.provider,(providers.get(row.provider)??0)+1);
        identity.append(element("p",(group.advertised?"Profile extension · ":group.kind==="metadata"?"Descriptor key · ":"")+counted(group.rows.length,"visible entry","visible entries")+(listsIncomplete()?" so far":""),"provider-total"));
        const implementations=element("div",undefined,"contract-implementers");
        implementations.append(element("p",providers.size?counted(providers.size,"declaring provider"):"No implementing entries "+(listsIncomplete()?"seen yet":"visible"),"fact"));
        const controls=element("div",undefined,"provider-kinds");
        for(const [provider,count] of [...providers].sort(([a],[b])=>a.localeCompare(b))){
          const action=button(provider+" · "+count,()=>browseContract(group,provider),"implementation");action.dataset.contractProvider=provider;action.dataset.contractGroup=key;controls.append(action);
        }
        implementations.append(controls);card.replaceChildren(identity,implementations);
        if(focused&&providers.has(focused))controls.querySelectorAll("button").forEach(action=>{if(action.dataset.contractProvider===focused)action.focus({preventScroll:true});});
        else if(active&&!focused&&!title.disabled)title.focus({preventScroll:true});
      }
      if(cards.children[position]!==card)cards.insertBefore(card,cards.children[position]??null);position++;
    });
  }

  function matchesQuery(row,query){
    return !query||[row.id,row.label,row.description,row.provider,...(row.metadataKeys??[])].some(value=>String(value??"").toLowerCase().includes(query));
  }
  function filteredRows() {
    const query=$("search").value.trim().toLowerCase(), provider=$("provider").value, kind=$("kind").value;
    return currentRows().filter(row => {
      if (tab==="contracts" && !contractMatches(row,contractFilter)) return false;
      return (!provider || row.provider===provider) && (!kind || row.surface===kind)
        && matchesQuery(row,query);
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
  function reconcileFilters(){
    syncProviderFilter();
    const complete=epoch && !listsIncomplete();
    if(preferredClassProvider && complete && !pairRows().some(pair=>
      pair.provider===preferredClassProvider && isObject(pair.ontology.shape)))preferredClassProvider="";
    if(!contractFilter)return;
    // Keep the reader's choice across a gap, but only display a currently admitted label.
    const key=contractGroupKey(contractFilter);
    const current=contractGroups().find(group=>group.rows.length && contractGroupKey(group)===key);
    if(!current && complete)contractFilter=null;
    else contractFilter.label=current?.label;
  }
  function renderList() {
    renderProviders();renderContracts();
    $("inventory-workspace").hidden=tab==="capabilities"?!$("provider-overview").hidden:!$("contract-overview").hidden;
    $("active-directory").textContent=tab==="contracts"?(contractFilter?.label??""):$("provider").value;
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
      const signature=JSON.stringify([tab,row.digest,row.provider,row.contract,Boolean(row.metric),Boolean(row.rhai),Boolean(row.concept),Boolean(row.relationships),Boolean(row.actions),row.metadataKeys,row.metadataKeysTruncated]);
      if(node.dataset.digest!==signature){
        node.dataset.digest=signature;
        const head=element("span",undefined,"entry-head");
        head.append(element("span",row.label,"entry-label"),
          element("span",row.contract?"SDK contract":row.metric?"Metric":row.rhai?"Rhai tool":row.concept?"Concept resolver":row.relationships?"Relationships":row.actions?"Actions":kinds[row.surface],"entry-kind"));
        node.replaceChildren(head,element("span",row.provider,"entry-provider"));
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
    $("inventory-heading").textContent=tab==="contracts"?(contractFilter?.label??"Contracts and tool schemas"):($("provider").value||"Discovered entries");
    $("inventory-count").textContent=String(filtered.length)+(listsIncomplete()?" seen so far":"");
    $("empty-entries").hidden=filtered.length>0;
    $("empty-entries").textContent=rows.size?(listsIncomplete()?"No matching entries seen yet. Discovery is incomplete.":"No entries match these filters."):!epoch||listsPending()?"Waiting for available entries."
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
      element("p",extensions.length?counted(extensions.length,"advertised extension"):"No extensions advertised","fact"),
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
    if(tab!=="ontology" && (!detail || detail.row?.digest!==row.digest || detail.status==="checking"))selectEntry(row.key);
  }

  function namedTool(name,row) {
    const target=rows.get(rowKey({...row.job,surface:"tools"},name));
    return target&&currentRow(target)?target:null;
  }
  function jumpTool(name,row) {
    const target=namedTool(name,row);
    if(!target)return;
    contractFilter=null;setTab("contracts");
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
    const recordLink=$("detail").querySelector("[data-record-link]");if(recordLink)recordLink.hidden=!currentRow(detail.row)||candidates(detail.row.id).length!==1;
    for(const action of $("detail").querySelectorAll("button[data-companion]")){
      action.disabled=!namedTool(action.dataset.companion,detail.row);
      action.nextElementSibling.hidden=!action.disabled;
    }
  }

  function appKey(target){
    return isObject(target)&&typeof target.owner==="string"&&typeof target.uri==="string"
      ?JSON.stringify([target.owner,target.uri]):null;
  }
  function listedApps(){
    const available=new Map();
    for(const slot of slots.values()){
      if(slot.surface!=="resources"||!slot.job)continue;
      for(const item of slot.items){
        const key=appKey(item.app);
        if(!key||item.id!==item.app.uri||typeof item.app.path!=="string")continue;
        // Shared linked runners can list the same App. Conflicting descriptors
        // leave the destination ambiguous until discovery agrees.
        if(!available.has(key))available.set(key,item);
        else if(available.get(key)?.digest!==item.digest||available.get(key)?.app.path!==item.app.path)
          available.set(key,null);
      }
    }
    return available;
  }
  function availableApp(row,available=listedApps()){
    const target=appKey(row.app??row.appTarget);
    return target&&currentRow(row)?available.get(target)??null:null;
  }
  function appAnchor(app,row){
    const action=element("a","Open "+app.label);
    action.href=app.app.path;
    action.dataset.appUri=app.app.uri;
    action.addEventListener("click",event=>{
      if(availableApp(row)?.digest!==app.digest)event.preventDefault();
    });
    return action;
  }
  function updateDetailApp(available){
    const container=$("detail").querySelector("[data-app-entry]");
    if(!container)return;
    const row=detail?.row,app=row&&availableApp(row,available);
    const signature=app?JSON.stringify([app.digest,app.app.path]):"";
    if(container.dataset.digest===signature)return;
    container.dataset.digest=signature;
    container.replaceChildren(...(app?[appAnchor(app,row)]:[]));
    container.hidden=!app;
  }
  function renderOntologyApps(available){
    const choices=new Map();
    for(const row of rows.values()){
      if(!row.concept)continue;
      const app=availableApp(row,available);
      if(app)choices.set(appKey(app.app),{app,row});
    }
    const ordered=[...choices.values()].sort((a,b)=>a.app.label.localeCompare(b.app.label)||a.app.id.localeCompare(b.app.id));
    const visible=ordered.slice(0,24);
    const container=$("ontology-app-links");
    const signature=JSON.stringify([ordered.length,visible.map(({app,row})=>[app.digest,row.key,row.digest])]);
    if(container.dataset.digest!==signature){
      container.dataset.digest=signature;
      container.replaceChildren(...visible.map(({app,row})=>{
        const line=element("div",undefined,"contract-link");
        line.append(element("span",app.app.owner),appAnchor(app,row));
        return line;
      }));
      if(ordered.length>visible.length)container.append(element("p","More Apps are available from their tool descriptors in Contracts.","muted"));
    }
    $("ontology-apps").hidden=ordered.length===0;
  }
  function updateAppLinks(){
    const available=listedApps();
    updateDetailApp(available);
    if(tab==="ontology")renderOntologyApps(available);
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

  function capabilityFlow(row,descriptor){
    const flow=element("section",undefined,"capability-flow");flow.setAttribute("aria-label","Declared operation flow");
    const input=descriptor.inputSchema,output=descriptor.outputSchema;
    const fields=schema=>isObject(schema?.properties)?Object.keys(schema.properties):[];
    const required=Array.isArray(input?.required)?[...new Set(input.required.filter(value=>typeof value==="string"))]:[];
    const renderFields=(title,names,note)=>{
      const stage=element("div",undefined,"flow-stage");stage.append(element("h3",title));
      const visible=names.slice(0,8);
      if(visible.length){const list=element("ul",undefined,"flow-fields");for(const name of visible)list.append(element("li",shorten(name,120)));stage.append(list);}
      if(names.length>visible.length)stage.append(element("p",counted(names.length-visible.length,"more declared field"),"fact"));
      if(note)stage.append(element("p",note,"fact"));
      return stage;
    };
    const other=fields(input).filter(name=>!required.includes(name)).length;
    const inputNote=!isObject(input)?"No input schema published.":!required.length?"No required field list declared.":"";
    const inputStage=renderFields("Required inputs",required,[inputNote,other?counted(other,"other declared field"):""].filter(Boolean).join(" "));
    const operation=element("div",undefined,"flow-operation");operation.append(element("p","Tool","eyebrow"),element("strong",row.label));
    const taskSupport=descriptor.execution?.taskSupport;
    if(["optional","required","forbidden"].includes(taskSupport))operation.append(element("p","Task support · "+taskSupport,"flow-hint"));
    if(typeof descriptor.annotations?.readOnlyHint==="boolean")operation.append(element("p","Read-only hint · "+descriptor.annotations.readOnlyHint,"flow-hint"));
    const returned=fields(output),outputStage=renderFields("Returned fields",returned,!isObject(output)?"No output schema published.":!returned.length?"No named return fields declared here.":"");
    const arrow=()=>{const node=element("span","→","flow-arrow");node.setAttribute("aria-hidden","true");return node;};
    flow.append(inputStage,arrow(),operation,arrow(),outputStage);return flow;
  }

  function renderDetail() {
    const panel=$("detail");
    panel.replaceChildren();
    if(!detail){panel.append(element("p","Select an entry to read its current descriptor.","empty"));return;}
    if(detail.status==="checking"){panel.append(element("p",listsPending()||!epoch?"Checking current availability…":"This entry is currently unavailable. Retry discovery.","empty"));return;}
    const row=detail.row;
    if(!row)return;
    panel.append(element("h2",row.label),element("p",row.provider+" · "+kinds[row.surface],"fact"));
    if(detail.status==="loading"){panel.append(element("p","Reading the current descriptor…","muted"));return;}
    if(detail.status==="unavailable"){
      panel.append(element("p",detail.reason,"empty"),button("Retry descriptor",()=>selectEntry(row.key)));
      return;
    }
    const descriptor=detail.descriptor,inContracts=tab==="contracts";
    if(typeof descriptor.description==="string")panel.append(element("p",descriptor.description,"description"));
    if(row.surface==="tools"&&!inContracts)panel.append(capabilityFlow(row,descriptor));
    const links=element("div",undefined,"descriptor-links");
    if(tab==="contracts"||contractEligible(row)){
      const destination=tab==="contracts"?"capabilities":"contracts";
      links.append(button(destination==="contracts"?"View in Contracts":"View in Capabilities",()=>{
        if(!currentRow(row)||detail?.row?.key!==row.key)return;
        contractFilter=null;preferredProvider=row.provider;syncProviderFilter();$("provider").value=row.provider;$("kind").value="";
        if(!matchesQuery(row,$("search").value.trim().toLowerCase()))$("search").value="";
        setTab(destination);
      }));
    }
    if(row.surface==="resources"&&canonicalRecord(row.id)){const action=button("Explore record relationships",()=>{if(currentRow(row)&&candidates(row.id).length===1)openRecord(row.id);});action.dataset.recordLink="";action.hidden=candidates(row.id).length!==1;links.append(action);}
    if(links.childElementCount)panel.append(links);
    if(row.surface==="tools"){
      if(inContracts)panel.append(schemaPanel("Input schema",descriptor.inputSchema),schemaPanel("Output schema",descriptor.outputSchema));
      if(isObject(row.metric)){
        panel.append(element("h3","Metric computation"));
        if(inContracts)panel.append(element("p",row.metric.runtime,"uri"));
        panel.append(relatedTool("Definition resolver",row.metric.definitionTool,row),
          relatedTool("Evidence reader",row.metric.evidenceTool,row));
      }
      if(isObject(row.concept))panel.append(element("h3","Concept resolution"),relatedTool("Domain listing",row.concept.domainTool,row));
      if(isObject(row.relationships))panel.append(element("h3","Relationship reader"));
      if(isObject(row.actions)){
        panel.append(element("h3","Available action descriptors"));
        for(const binding of row.actions.bindings??[])panel.append(relatedTool(binding.action,binding.targetTool,row));
      }
      if(isObject(row.rhai)){
        panel.append(element("h3","Rhai context"));
        if(inContracts)panel.append(element("p",row.rhai.resourceUri,"uri"));
        panel.append(relatedTool("Validator",row.rhai.validationTool,row));
        if(inContracts)panel.append(button("Read context",()=>loadAuxiliary("rhai",row)));
      }
    }
    if(row.contract&&inContracts){
      panel.append(element("h3","SDK contract"),button("Read SDK declaration",()=>loadAuxiliary("contract",row)));
    }
    if(row.app||row.appTarget){
      const app=element("div",undefined,"contract-link");app.dataset.appEntry="";app.hidden=true;
      panel.append(app);updateDetailApp(listedApps());
    }
    if(inContracts&&isObject(descriptor._meta))panel.append(jsonBlock("Descriptor extensions",descriptor._meta));
    const identity=element("details");identity.append(element("summary","Exact entry identifier"),element("p",row.id,"uri"));panel.append(identity,jsonBlock("Exact MCP descriptor",descriptor));
    if(inContracts&&detail.auxiliary){
      const auxiliary=detail.auxiliary;
      panel.append(element("h3",auxiliary.kind==="contract"?"SDK declaration":"Rhai context"));
      if(auxiliary.status==="loading")panel.append(element("p","Reading current data…","muted"));
      else if(auxiliary.status==="unavailable")panel.append(element("p","This resource is unavailable.","muted"));
      else {
        panel.append(element("p",auxiliary.uri,"uri"));
        if(auxiliary.kind==="rhai")renderRhaiContext(panel,auxiliary.value);
        panel.append(jsonBlock("Exact JSON",auxiliary.value));
      }
    }
  }

  function renderRhaiContext(panel,context){
    const profile=context.profile;
    if(context.revision!==1||context.convention!=="ai.veoveo/rhai"||!isObject(profile))return;
    panel.append(element("p",profile.name+" · Revision "+context.revision,"fact"),element("p","Imports: "+profile.imports,"fact"));
    for(const [name,phase] of Object.entries(profile.phases??{})){
      const section=element("section",undefined,"schema");section.append(element("h3",name));
      const body=element("div",undefined,"phase-context");
      for(const entry of phase.entries??[]){
        const title=entry.kind==="script_body"?"Script body":entry.function?.name+" / "+entry.function?.arity+(entry.optional?" (optional)":"");
        const description=context.phases?.[name]?.entries?.find(item=>item.entry.kind===entry.kind&&(entry.kind==="script_body"||item.entry.function?.name===entry.function?.name&&item.entry.function?.arity===entry.function?.arity));
        body.append(element("p",title,"relation"));
        if(description)body.append(element("p",(description.parameters??[]).join(", ")+" → "+description.result,"fact"));
      }
      for(const effect of profile.effects??[])if(effect.phases.includes(name))body.append(element("p","Effect: "+[effect.callable.namespace,effect.callable.function.name].filter(Boolean).join("::")+" / "+effect.callable.function.arity,"fact"));
      body.append(jsonBlock("Limits",phase.limits),jsonBlock("Bindings",context.phases?.[name]?.bindings));
      section.append(body);panel.append(section);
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

  // The browser proposes a match. Both template expansions and the native
  // record authorization are checked again by the host before every read.
  function templateModes(template){
    if(typeof template!=="string"||/[?#]/.test(template))return null;
    const pieces=template.split("/"),variables=new Map();
    if(pieces.length<4||!pieces[2]||/[{}]/.test(pieces[2]))return null;
    const last=pieces.length-1-(pieces.at(-1)===""?1:0);
    for(let index=3;index<pieces.length;index++){
      const part=pieces[index],variable=/^\{(\+)?([A-Za-z0-9_.]+)\}$/.exec(part);
      if(variable){
        if(variables.has(variable[2])||variable[1]&&index!==last)return null;
        variables.set(variable[2],{index,tail:Boolean(variable[1])});
      }else if(/[{}]/.test(part))return null;
    }
    return variables.size?{pieces,variables}:null;
  }
  function matchesRecord(template,marker,record){
    if(!canonicalRecord(record)||!isObject(marker)||marker.revision!==1||!isObject(marker.bindings))return false;
    const source=templateModes(template),target=templateModes(marker.descriptionTemplate);
    if(!source||!target||source.variables.size!==target.variables.size||Object.keys(marker.bindings).length!==source.variables.size)return false;
    for(const [name,variable] of source.variables){
      if(!Object.hasOwn(marker.bindings,name)||marker.bindings[name]!==name||target.variables.get(name)?.tail!==variable.tail)return false;
    }
    const expected=source.pieces,actual=record.split("/"),byIndex=new Map([...source.variables.values()].map(value=>[value.index,value]));
    const trailing=expected.at(-1)==="";let at=0;
    for(let index=0;index<expected.length;index++){
      const variable=byIndex.get(index);
      if(!variable){if(expected[index]!==actual[at++])return false;continue;}
      const end=variable.tail?actual.length-(trailing?1:0):at+1;
      if(end<=at)return false;
      for(;at<end;at++){
        if(!actual[at])return false;
        try{
          const decoded=decodeURIComponent(actual[at]);
          if(!decoded||decoded==="."||decoded===".."||variable.tail&&/[\/\\]/.test(decoded))return false;
        }catch{return false;}
      }
    }
    return at===actual.length;
  }
  function pairRows(){
    const pairs=[];
    for(const row of rows.values()){
      if(row.surface!=="resource_templates"||!currentRow(row)||!isObject(row.ontology))continue;
      const target=rows.get(rowKey(row.job,row.ontology.descriptionTemplate));
      if(!target||!currentRow(target)||!sameProvider(row,target))continue;
      pairs.push({...row,target});
    }
    return pairs.sort((a,b)=>a.provider.localeCompare(b.provider)||a.id.localeCompare(b.id));
  }
  function candidates(record){
    return pairRows().filter(pair=>matchesRecord(pair.id,pair.ontology,record));
  }
  function listsPending(){return slots.size<slotCount||[...slots.values()].some(slot=>slot.status==="pending");}
  function listsIncomplete(){return slots.size<slotCount||[...slots.values()].some(slot=>slot.status!=="complete");}

  const SH_TARGET="http://www.w3.org/ns/shacl#targetClass",SH_PROPERTY="http://www.w3.org/ns/shacl#property";
  const SH_PATH="http://www.w3.org/ns/shacl#path",SH_INVERSE="http://www.w3.org/ns/shacl#inversePath",SH_CLASS="http://www.w3.org/ns/shacl#class";
  function clearClassOverview(){
    classSignature="";classViewport?.observer?.disconnect();classViewport=null;$("class-content").replaceChildren();$("class-status").textContent="";
    $("class-provider").replaceChildren(new Option("All providers",""));
  }
  function classDeclarations(pairs){
    const classes=new Map(),edges=new Map();
    const attach=(id,pair)=>{
      if(!classes.has(id))classes.set(id,new Map());classes.get(id).set(pair.key,pair);
    };
    for(const pair of pairs){
      const shape=pair.ontology.shape,klass=shape?.[SH_TARGET]?.[0]?.["@id"];
      if(typeof klass!=="string")continue;
      attach(klass,pair);
      for(const property of shape[SH_PROPERTY]??[]){
        const path=property[SH_PATH]?.[0],related=property[SH_CLASS]?.[0]?.["@id"];
        const reverse=typeof path?.[SH_INVERSE]?.[0]?.["@id"]==="string";
        const predicate=reverse?path[SH_INVERSE][0]["@id"]:path?.["@id"];
        if(typeof related!=="string"||typeof predicate!=="string")continue;
        attach(related,pair);
        const subject=reverse?related:klass,object=reverse?klass:related,key=JSON.stringify([subject,predicate,object]);
        if(!edges.has(key))edges.set(key,{subject,predicate,object,contributors:new Map()});
        edges.get(key).contributors.set(pair.key,pair);
      }
    }
    return {classes,edges:[...edges.values()].sort((a,b)=>JSON.stringify([a.subject,a.predicate,a.object]).localeCompare(JSON.stringify([b.subject,b.predicate,b.object])))};
  }
  function contributorDetails(contributors){
    const details=element("details");details.append(element("summary",contributors.size+(contributors.size===1?" contributing template":" contributing templates")));
    details.addEventListener("toggle",()=>{
      if(!details.open||details.childElementCount!==1)return;
      const list=element("ul");
      for(const pair of contributors.values()){
        const item=element("li"),action=button(pair.provider+" · "+pair.label,()=>{
          if(!currentRow(pair)||!currentRow(pair.target))return;
          contractFilter=null;setTab("contracts");preferredProvider=pair.provider;syncProviderFilter();$("provider").value=pair.provider;$("search").value="";$("kind").value="";
          selectEntry(pair.key,true);
        });item.append(action,element("p",pair.id,"uri"));list.append(item);
      }
      details.append(list);
    });return details;
  }

  function selectClass(id){
    const {classes}=classDeclarations(pairRows().filter(pair=>!$("class-provider").value||pair.provider===$("class-provider").value));
    if(id&&!classes.has(id))return;
    classFocus=classFocus===id?"":id;classPage=0;declarationEdgePage=0;
    classViewport??={};classViewport.view=null;classViewport.followFocus=Boolean(classFocus);
    renderClassOverview(pairRows());
  }
  function classAction(id){
    const action=button(lastTerm(id),()=>selectClass(id),"class-action");action.dataset.klass=id;
    action.setAttribute("aria-label","Focus class "+id);action.setAttribute("aria-pressed",String(id===classFocus));return action;
  }
  function classRelation(edge,includeContributors=true){
    const item=element("div",undefined,"class-statement"),line=element("div",undefined,"statement-line");
    line.append(classAction(edge.subject),element("span",predicateLabel(edge.predicate)+" →","statement-predicate"),classAction(edge.object));item.append(line);
    const details=element("details");details.append(element("summary","Exact declaration"),element("p",edge.subject+" → "+edge.object,"uri"),element("p",edge.predicate,"uri"));
    if(includeContributors)details.append(contributorDetails(edge.contributors));item.append(details);return item;
  }
  function renderClassOverview(pairs){
    $("class-overview").hidden=Boolean(recordIntent);
    if(recordIntent)return;
    const shaped=pairs.filter(pair=>isObject(pair.ontology.shape));
    const providers=[...new Set(shaped.map(pair=>pair.provider))].sort();
    const select=$("class-provider"),previous=preferredClassProvider||select.value;
    if(JSON.stringify([...select.options].slice(1).map(option=>option.value))!==JSON.stringify(providers)){
      select.replaceChildren(new Option("All providers",""),...providers.map(provider=>new Option(provider,provider)));
      select.value=providers.includes(previous)?previous:"";
    }
    const selected=shaped.filter(pair=>!select.value||pair.provider===select.value),{classes,edges}=classDeclarations(selected);
    if(classFocus&&!classes.has(classFocus)){classFocus="";classPage=0;declarationEdgePage=0;classViewport?.observer?.disconnect();classViewport=null;}
    const signature=JSON.stringify([select.value,classFocus,classPage,declarationEdgePage,listsIncomplete(),selected.map(pair=>[pair.key,pair.digest,pair.target.digest])]);
    if(signature===classSignature)return;
    classSignature=signature;
    const panel=$("class-content");
    $("class-status").textContent=classes.size+(classes.size===1?" class":" classes")+" · "+edges.length+(edges.length===1?" relationship":" relationships")+(listsIncomplete()?" · Discovery incomplete":"");
    if(!classes.size){panel.replaceChildren(element("p",listsIncomplete()?"Waiting for declared shapes from available providers.":"No available templates publish a class shape.","empty"));return;}
    const degrees=new Map([...classes.keys()].map(id=>[id,{incoming:0,outgoing:0}]));
    for(const edge of edges){degrees.get(edge.subject).outgoing++;degrees.get(edge.object).incoming++;}
    const nodes=[...classes.keys()].sort().map(id=>{
      const {incoming,outgoing}=degrees.get(id),role=incoming&&outgoing?"both":incoming?"inbound":outgoing?"outbound":"isolated";
      return {id,label:lastTerm(id),type:incoming||outgoing?`${incoming} in · ${outgoing} out`:"Isolated class",category:"class",role,action:()=>selectClass(id)};
    });
    classViewport??={followFocus:Boolean(classFocus)};
    const explorer=networkExplorer(nodes,edges,{focus:classFocus,viewport:classViewport,title:"Declared class relationships",classMap:true});
    const inspector=element("aside",undefined,"network-inspector");
    if(classFocus){
      const inbound=edges.filter(edge=>edge.object===classFocus),outbound=edges.filter(edge=>edge.subject===classFocus);
      inspector.append(element("p","Focused class","eyebrow"),element("h3",lastTerm(classFocus)),element("p",inbound.length+" incoming · "+outbound.length+" outgoing","fact"),
        button("Clear focus",()=>selectClass(classFocus),"text-action"),contributorDetails(classes.get(classFocus)));
      const focusedEdges=edges.filter(edge=>edge.subject===classFocus||edge.object===classFocus);
      for(const edge of focusedEdges.slice(0,12))inspector.append(classRelation(edge,false));
      if(focusedEdges.length>12)inspector.append(element("p","All relationships are available in the text index.","muted"));
      if(!focusedEdges.length)inspector.append(element("p","This class has no declared relationships.","muted"));
    }else inspector.append(element("p","Explore the map","eyebrow"),element("h3","Select a class"),element("p","Focus its exact incoming and outgoing predicates and the templates that declare them.","muted"));
    const diagram=element("div",undefined,"network-layout");diagram.append(explorer,inspector);

    const all=[...classes.keys()].sort(),classList=pageOf(all,classPage,18);classPage=classList.page;
    const focusedEdges=classFocus?edges.filter(edge=>edge.subject===classFocus||edge.object===classFocus):edges;
    const edgeList=pageOf(focusedEdges,declarationEdgePage,12);declarationEdgePage=edgeList.page;
    const classIndex=element("details",undefined,"class-index");classIndex.append(element("summary","Class index ("+classes.size+")"));
    const classButtons=element("div",undefined,"class-buttons");
    for(const id of classList.items){const tile=element("article",undefined,"class-tile");tile.append(classAction(id),contributorDetails(classes.get(id)));classButtons.append(tile);}
    classIndex.append(classButtons);
    if(classList.last)classIndex.append(relationControls(classList,all.length,delta=>{classPage+=delta;renderClassOverview(pairs);return panel.querySelector(".class-index .pagination");}));
    const facts=element("details",undefined,"class-relations");facts.append(element("summary","Directed statements ("+focusedEdges.length+")"));
    if(!focusedEdges.length)facts.append(element("p",classFocus?"This class has no declared relationships.":"The available classes have no declared relationships.","muted"));
    for(const edge of edgeList.items)facts.append(classRelation(edge));
    if(edgeList.last)facts.append(relationControls(edgeList,focusedEdges.length,delta=>{declarationEdgePage+=delta;renderClassOverview(pairs);return panel.querySelector(".class-relations .pagination");}));
    const focused=document.activeElement?.dataset?.klass,quickFocused=document.activeElement?.dataset?.classQuick,wasIndex=panel.querySelector(".class-index")?.open,wasFacts=panel.querySelector(".class-relations")?.open;
    classIndex.open=Boolean(wasIndex);facts.open=Boolean(wasFacts);
    panel.replaceChildren(diagram,classIndex,facts);
    if(quickFocused)panel.querySelector("[data-class-quick]")?.focus({preventScroll:true});
    else if(focused)[...panel.querySelectorAll("[data-klass]")].find(node=>node.dataset.klass===focused)?.focus({preventScroll:true});
  }

  function renderPairs(){
    const pairs=pairRows(),container=$("pairs");
    renderClassOverview(pairs);
    renderOntologyApps(listedApps());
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
        const exact=element("details");exact.append(element("summary","Exact templates and bindings"),dl);
        card.replaceChildren(element("h3",pair.label),element("p",pair.provider,"fact"),exact);
        if(records.length){
          const section=element("div",undefined,"pair-records");
          section.append(element("h4","Listed records"));
          for(const row of visibleRecords)section.append(button(recordLabel({"@id":row.id}),()=>{if(currentRow(row)&&candidates(row.id).length===1)openRecord(row.id);},"record-button"));
          if(records.length>visibleRecords.length)section.append(element("p",String(records.length-visibleRecords.length)+" more listed records. Browse them in Capabilities.","muted"));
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
  function syncRecordTrail(){
    const active=recordTrailIndex>=0&&recordTrail[recordTrailIndex]===recordIntent;
    $("record-back").disabled=!active||recordTrailIndex===0;
    $("record-forward").disabled=!active||recordTrailIndex===recordTrail.length-1;
    $("record-back").hidden=$("record-forward").hidden=!active||recordTrail.length<2;
  }
  function visitRecord(record,push,previous){
    if(push){
      if(fragmentRecord()===record)return;
      if(!previous||recordTrail[recordTrailIndex]!==previous){recordTrail=[];recordTrailIndex=-1;}
      recordTrail=recordTrail.slice(0,recordTrailIndex+1);recordTrail.push(record);recordTrailIndex=recordTrail.length-1;
      history.pushState({catalogRecordIndex:recordTrailIndex},"","/catalog#record="+encodeURIComponent(record));
    }else{
      const index=history.state?.catalogRecordIndex;
      if(Number.isSafeInteger(index)&&recordTrail[index]===record)recordTrailIndex=index;
      else if(recordTrail[recordTrailIndex]!==record){
        recordTrail=[record];recordTrailIndex=0;
        history.replaceState({catalogRecordIndex:0},"","/catalog#record="+encodeURIComponent(record));
      }
    }
    syncRecordTrail();
  }
  function openRecord(value,push=true){
    const record=canonicalRecord(typeof value==="string"?value.trim():"");
    if(!record){
      $("selected-description").hidden=false;
      clearGraphData();recordIntent=null;syncRecordTrail();
      $("graph-uri").textContent="";
      $("graph-status").textContent="Enter a canonical native record URI.";
      return;
    }
    const previous=recordIntent;if(previous!==record)clearGraphData();
    recordIntent=record;
    $("record").value=record;
    visitRecord(record,push,previous);
    setTab("ontology",false,true);
    maybeDescribe();
  }
  function backToPairs(push=true){
    recordIntent=null;clearGraphData();syncRecordTrail();
    $("selected-description").hidden=true;$("graph-uri").textContent="";$("graph-status").textContent="";
    $("record").value="";
    if(push&&window.location.hash!=="#ontology")history.pushState(null,"","/catalog#ontology");
    if(tab==="ontology")renderPairs();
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
        if(reply.epoch!==expected||reply.record!==record||!isObject(reply.description)||reply.description["@id"]!==record)throw new ReadFailure(409);
        const same=JSON.stringify(graph.document)===JSON.stringify(reply.description);
        graph={identity,record,dependencies:[pair,pair.target],pending:false,document:same?graph.document:reply.description,checked:Date.now(),visualKey:same?graph.visualKey:null};
        $("graph-status").textContent="Description checked just now. Related records are mentions until opened separately.";
        if(!same)renderGraph(reply.description);else refreshGraphPresentation();
      }catch{
        if(token!==graphToken||epoch!==expected||controller.signal.aborted||signedOut)return;
        graph={identity,record,dependencies:[pair,pair.target],pending:false,checked:Date.now()};
        $("graph-content").replaceChildren();$("graph-heading").textContent="Record description";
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
  const predicateLabel=iri=>shorten(lastTerm(iri).replace(/([a-z])([A-Z])/g,"$1 $2").replaceAll("_"," "),32);
  const NODE_W=176,NODE_H=70;
  function networkLayout(nodes,edges,root){
    const ids=nodes.map(node=>node.id),adjacent=new Map(ids.map(id=>[id,new Set()]));
    for(const edge of edges){
      if(!adjacent.has(edge.subject)||!adjacent.has(edge.object)||edge.subject===edge.object)continue;
      adjacent.get(edge.subject).add(edge.object);adjacent.get(edge.object).add(edge.subject);
    }
    const visited=new Set(),components=[];
    for(const id of ids){
      if(visited.has(id))continue;
      const members=[id];visited.add(id);
      for(let index=0;index<members.length;index++)for(const neighbor of adjacent.get(members[index])){
        if(!visited.has(neighbor)){visited.add(neighbor);members.push(neighbor);}
      }
      const seed=members.includes(root)?root:members.slice().sort((a,b)=>adjacent.get(b).size-adjacent.get(a).size||a.localeCompare(b))[0];
      const ordered=[seed],included=new Set(ordered);
      for(let index=0;index<ordered.length;index++)for(const neighbor of [...adjacent.get(ordered[index])].sort())if(!included.has(neighbor)){included.add(neighbor);ordered.push(neighbor);}
      components.push(ordered);
    }
    components.sort((a,b)=>Number(b.includes(root))-Number(a.includes(root))||b.length-a.length||a[0].localeCompare(b[0]));
    const positions=new Map(),layouts=[];
    for(const members of components){
      const n=members.length,layout=[];let w,h,grid=null;
      if(n===1){w=NODE_W+40;h=NODE_H+66;layout.push({x:w/2,y:h/2});}
      else if(n===2){w=2*NODE_W+140;h=NODE_H+110;layout.push({x:NODE_W/2+26,y:h/2},{x:w-NODE_W/2-26,y:h/2});}
      else if(n===3){
        w=2*NODE_W+160;h=2*NODE_H+156;
        layout.push({x:NODE_W/2+22,y:h/2},{x:w-NODE_W/2-22,y:NODE_H/2+28},{x:w-NODE_W/2-22,y:h-NODE_H/2-28});
      }else if(n<=10){
        const rx=Math.max(222,(n-1)*42),ry=Math.max(128,(n-1)*28);
        w=2*rx+NODE_W+80;h=2*ry+NODE_H+116;
        layout.push({x:w/2,y:h/2});
        for(let index=1;index<n;index++){
          const theta=-Math.PI/2+(index-1)/(n-1)*2*Math.PI;
          layout.push({x:w/2+rx*Math.cos(theta),y:h/2+ry*Math.sin(theta)});
        }
      }else{
        const columns=Math.ceil(Math.sqrt(n*1.25)),rows=Math.ceil(n/columns),dx=244,dy=140;
        grid={columns,rows,dx,dy};
        w=columns*dx+38;h=rows*dy+46;
        for(let index=0;index<n;index++){
          const column=index%columns,row=Math.floor(index/columns);
          layout.push({x:142+column*dx,y:86+row*dy,column,row});
        }
      }
      layouts.push({members,layout,w,h,grid,id:layouts.length});
    }
    function place(component,x,y){
      component.members.forEach((id,index)=>{
        const point=component.layout[index];
        positions.set(id,{...point,x:x+point.x,y:y+point.y,component:component.id,grid:component.grid});
      });
    }
    // Keep a connected component at full scale beside smaller components.
    // Every position still comes from the declared adjacency, including isolates.
    const primary=layouts[0],others=layouts.slice(1);
    let width=0,height=0;
    if(primary?.members.length>=3&&others.length&&primary.w<=1060&&others.every(component=>component.w<=500)){
      const sideWidth=Math.max(436,...others.map(component=>component.w)),sideX=primary.w+30;
      let x=0,y=0,rowHeight=0;
      for(const component of others){
        if(x&&x+component.w>sideWidth){x=0;y+=rowHeight+10;rowHeight=0;}
        place(component,sideX+x,y+24);x+=component.w+10;rowHeight=Math.max(rowHeight,component.h);
      }
      const sideHeight=y+rowHeight;
      place(primary,12,24+Math.max(0,(sideHeight-primary.h)/2));
      width=sideX+sideWidth+16;height=Math.max(primary.h,sideHeight)+48;
    }else{
      let x=24,y=24,rowHeight=0;
      for(const component of layouts){
        if(x>24&&x+component.w>1160){x=24;y+=rowHeight+16;rowHeight=0;}
        place(component,x,y);x+=component.w+16;rowHeight=Math.max(rowHeight,component.h);width=Math.max(width,x+8);
      }
      height=y+rowHeight+24;
    }
    const finalWidth=Math.max(650,width),finalHeight=Math.max(250,height);
    for(const point of positions.values()){point.x+=(finalWidth-width)/2;point.y+=(finalHeight-height)/2;}
    return {positions,width:finalWidth,height:finalHeight};
  }
  const boxOf=(point,pad=0)=>({point,left:point.x-NODE_W/2-pad,right:point.x+NODE_W/2+pad,top:point.y-NODE_H/2-pad,bottom:point.y+NODE_H/2+pad});
  const distance=(a,b)=>Math.hypot(a.x-b.x,a.y-b.y);
  function overlap(a,b){return a.left<b.right&&a.right>b.left&&a.top<b.bottom&&a.bottom>b.top;}
  function crossesBox(a,b,box){
    let enter=0,leave=1;
    const dx=b.x-a.x,dy=b.y-a.y;
    if(!dx){if(a.x<=box.left||a.x>=box.right)return false;}
    else{
      const near=(box.left-a.x)/dx,far=(box.right-a.x)/dx;
      enter=Math.max(enter,Math.min(near,far));leave=Math.min(leave,Math.max(near,far));
      if(enter>=leave)return false;
    }
    if(!dy){if(a.y<=box.top||a.y>=box.bottom)return false;}
    else{
      const near=(box.top-a.y)/dy,far=(box.bottom-a.y)/dy;
      enter=Math.max(enter,Math.min(near,far));leave=Math.min(leave,Math.max(near,far));
    }
    return enter<leave;
  }
  function boxBoundary(center,toward){
    const dx=toward.x-center.x,dy=toward.y-center.y,scale=Math.max(Math.abs(dx)/(NODE_W/2),Math.abs(dy)/(NODE_H/2));
    return scale?{x:center.x+dx/scale,y:center.y+dy/scale}:center;
  }
  function routeLength(points){return points.slice(1).reduce((length,point,index)=>length+distance(points[index],point),0);}
  function clearRoute(points,boxes){return points.slice(1).every((point,index)=>!boxes.some(box=>crossesBox(points[index],point,box)));}
  function polylineGeometry(points){return {samples:points,d:points.map((point,index)=>(index?"L ":"M ")+point.x+" "+point.y).join(" ")};}
  function gridRoute(source,target,boxes,offset){
    const grid=source.grid;
    if(!grid||target.grid!==grid)return null;
    // The layout pitch leaves 56–58 pixels between the padded boxes.
    // Use only the inner cell corridors, with a bounded distinct lane for
    // parallel statements. Each candidate has at most five segments.
    const lane=18*offset/(Math.abs(offset)+36);
    const corridors=(point,horizontal)=>{
      const index=horizontal?point.row:point.column,count=horizontal?grid.rows:grid.columns,
        center=horizontal?point.y:point.x,pitch=horizontal?grid.dy:grid.dx;
      const choices=[];
      if(index>0)choices.push(center-pitch/2+lane);
      if(index<count-1)choices.push(center+pitch/2+lane);
      return choices;
    };
    let best=null,length=Infinity;
    const consider=points=>{
      const route=points.filter((point,index)=>!index||distance(point,points[index-1])>0);
      if(route.length<2)return;
      route[0]=boxBoundary(source,route[1]);route[route.length-1]=boxBoundary(target,route.at(-2));
      const cost=routeLength(route);
      if(cost<length&&clearRoute(route,boxes)){best=route;length=cost;}
    };
    const sy=corridors(source,true),ty=corridors(target,true),sx=corridors(source,false),tx=corridors(target,false);
    for(const from of sy)for(const to of ty)for(const rail of tx)consider([
      source,{x:source.x,y:from},{x:rail,y:from},{x:rail,y:to},{x:target.x,y:to},target,
    ]);
    for(const from of sx)for(const to of tx)for(const rail of ty)consider([
      source,{x:from,y:source.y},{x:from,y:rail},{x:to,y:rail},{x:to,y:target.y},target,
    ]);
    return best;
  }
  function visibilityRoute(source,target,boxes,index){
    // The ordinary curved edge is used unless it intersects an unrelated node.
    // Try an unobstructed corner before searching the corner visibility graph.
    // A connected small component has at most ten nodes. Do not build a
    // visibility graph over unrelated components or a dense grid.
    const local=boxes.filter(box=>box.point.component===source.component);
    if(local.length>10)return null;
    const startBox=boxOf(source,3),endBox=boxOf(target,3),avoid=[...boxes,startBox,endBox];
    const visible=(a,b)=>!avoid.some(box=>box.point!==a&&box.point!==b&&crossesBox(a,b,box));
    const margin=10+index*4,corners=local.flatMap(box=>[
      {x:box.left-margin,y:box.top-margin},{x:box.right+margin,y:box.top-margin},
      {x:box.left-margin,y:box.bottom+margin},{x:box.right+margin,y:box.bottom+margin},
    ]).filter(point=>!avoid.some(box=>point.x>box.left&&point.x<box.right&&point.y>box.top&&point.y<box.bottom));
    const single=corners.filter(point=>visible(source,point)&&visible(point,target)).sort((a,b)=>routeLength([source,a,target])-routeLength([source,b,target]));
    if(single.length)return [source,single[0],target];
    const points=[source,target,...corners],costs=points.map(()=>Infinity),previous=points.map(()=>-1),settled=new Set();costs[0]=0;
    for(let step=0;step<points.length;step++){
      let nearest=-1;
      for(let i=0;i<points.length;i++)if(!settled.has(i)&&Number.isFinite(costs[i])&&(nearest<0||costs[i]<costs[nearest]))nearest=i;
      if(nearest<0)return null;
      if(nearest===1)break;
      settled.add(nearest);
      for(let i=1;i<points.length;i++){
        const cost=costs[nearest]+distance(points[nearest],points[i]);
        if(!settled.has(i)&&cost<costs[i]&&visible(points[nearest],points[i])){costs[i]=cost;previous[i]=nearest;}
      }
    }
    if(!Number.isFinite(costs[1]))return null;
    const route=[];let cursor=1;
    for(let step=0;step<points.length&&cursor>=0;step++){
      route.unshift(points[cursor]);if(cursor===0)return route;cursor=previous[cursor];
    }
    return null;
  }
  function edgeGeometry(source,target,offset,selfIndex,boxes){
    const obstacles=boxes.filter(box=>box.point!==source&&box.point!==target);
    if(source===target){
      const radius=58+selfIndex*23;
      let first=null;
      for(const [dx,dy] of [[0,-1],[0,1],[-1,0],[1,0]]){
        const normal={x:-dy,y:dx},side=dx?NODE_W/2:NODE_H/2,half=dx?NODE_H/2:NODE_W/2;
        const at=(depth,tangent)=>({x:source.x+dx*depth+normal.x*tangent,y:source.y+dy*depth+normal.y*tangent});
        const start=at(side,half-20),end=at(side,-half+20),one=at(side+radius,half),two=at(side+radius,-half);
        const samples=Array.from({length:25},(_,i)=>{const t=i/24,u=1-t;return {x:u**3*start.x+3*u*u*t*one.x+3*u*t*t*two.x+t**3*end.x,y:u**3*start.y+3*u*u*t*one.y+3*u*t*t*two.y+t**3*end.y};});
        const curve={samples,d:`M ${start.x} ${start.y} C ${one.x} ${one.y}, ${two.x} ${two.y}, ${end.x} ${end.y}`};
        first??=curve;if(clearRoute(samples,obstacles))return curve;
      }
      return first;
    }
    const dx=target.x-source.x,dy=target.y-source.y,length=Math.hypot(dx,dy)||1,
      control={x:(source.x+target.x)/2-dy/length*offset*1.5,y:(source.y+target.y)/2+dx/length*offset*1.5};
    const start=boxBoundary(source,control),end=boxBoundary(target,control);
    const samples=Array.from({length:25},(_,i)=>{const t=i/24,u=1-t;return {x:u*u*start.x+2*u*t*control.x+t*t*end.x,y:u*u*start.y+2*u*t*control.y+t*t*end.y};});
    const curve={samples,d:`M ${start.x} ${start.y} Q ${control.x} ${control.y} ${end.x} ${end.y}`};
    if(clearRoute(samples,obstacles))return curve;
    if(source.grid){
      const route=gridRoute(source,target,obstacles,offset);
      return route?polylineGeometry(route):curve;
    }
    const route=visibilityRoute(source,target,obstacles,selfIndex);
    if(!route)return curve;
    route[0]=boxBoundary(source,route[1]);route[route.length-1]=boxBoundary(target,route.at(-2));
    return polylineGeometry(route);
  }
  // Wrap ordinary labels by words. A long unbroken identifier is abbreviated
  // only beyond the two readable lines; its exact label remains on the node.
  function labelLines(value,limit){
    if(value.length<=limit)return [value];
    const space=value.lastIndexOf(" ",limit),split=space>0?space:limit;
    return [value.slice(0,split),shorten(value.slice(split).trimStart(),limit)];
  }
  function routeSample(points,fraction){
    const total=routeLength(points);let remaining=total*fraction;
    for(let i=1;i<points.length;i++){
      const a=points[i-1],b=points[i],length=distance(a,b);
      if(length&&remaining<=length)return {x:a.x+(b.x-a.x)*remaining/length,y:a.y+(b.y-a.y)*remaining/length,nx:-(b.y-a.y)/length,ny:(b.x-a.x)/length};
      remaining-=length;
    }
    return {...points.at(-1),nx:0,ny:1};
  }
  function placePredicate(layout,geometry,text,occupied){
    const lines=labelLines(text,22),w=Math.max(...lines.map(line=>labelWidth(line,12)))+12,h=lines.length*14+8;
    const anchor=routeSample(geometry.samples,.5);
    const tryAt=(x,y,leader=null)=>{
      const box={left:x-w/2,right:x+w/2,top:y-h/2,bottom:y+h/2};
      if(box.left<(layout.x??0)+5||box.right>(layout.x??0)+layout.width-5||box.top<(layout.y??0)+5||box.bottom>(layout.y??0)+layout.height-5||occupied.some(other=>overlap(box,other)))return null;
      occupied.push(box);return {x,y,lines,box,leader};
    };
    const samples=[.5,.35,.65,.2,.8].map(fraction=>routeSample(geometry.samples,fraction));
    for(const offset of [12,-12,24,-24,38,-38,54,-54,72,-72])for(const point of samples){
      const placement=tryAt(point.x+point.nx*offset,point.y+point.ny*offset,Math.abs(offset)>24?point:null);
      if(placement)return placement;
    }
    // In a dense neighborhood reserve a readable empty label position with
    // a light leader back to the actual directed edge.
    for(let radius=24;radius<=240;radius+=24)for(const [x,y] of [[1,0],[-1,0],[0,1],[0,-1],[1,1],[-1,1],[1,-1],[-1,-1]]){
      const placement=tryAt(anchor.x+x*radius,anchor.y+y*radius,anchor);if(placement)return placement;
    }
    const y=(layout.y??0)+layout.height+h/2+6,x=layout.x??0;layout.height+=h+16;
    return tryAt(Math.min(x+layout.width-w/2-5,Math.max(x+w/2+5,anchor.x)),y,anchor);
  }
  function labelWidth(value,size){
    return [...value].reduce((width,char)=>{
      const ratio=/^[ilIjtf .,:]$/.test(char) ? .39 : /^[MW@%]$/.test(char) ? .96 : /^[A-Z0-9]$/.test(char) ? .72 : char.codePointAt(0)>255 ? 1 : .60;
      return width+size*ratio;
    },0);
  }
  function svgLabel(lines,x,y,cls,anchor="middle"){
    const text=svgElement("text",{class:cls,x,y,"text-anchor":anchor});
    lines.forEach((line,index)=>{
      const span=svgElement("tspan",{x,dy:index?14:0},line);
      if(line.length>1){
        const size=cls==="network-label"?14:cls==="network-type"?11:12,width=labelWidth(line,size);
        span.setAttribute("textLength",String(anchor==="start"?Math.min(NODE_W-42,width):width));span.setAttribute("lengthAdjust","spacingAndGlyphs");
      }
      text.append(span);
    });return text;
  }
  function focusViewport(layout,focus,width,height){
    const point=layout.positions.get(focus);
    if(!point||width<=0||height<=0)return null;
    const fitScale=Math.min(width/layout.width,height/layout.height),targetScale=1.05;
    if(fitScale>=targetScale)return null;
    const w=width/targetScale,h=height/targetScale;
    return {x:point.x-w/2,y:point.y-h/2,w,h};
  }
  function networkExplorer(nodes,edges,{focus="",viewport,title,classMap=false}){
    viewport.observer?.disconnect();
    const layout=networkLayout(nodes,edges,classMap?null:focus||null),wrap=element("div",undefined,"network-explorer"),
      toolbar=element("div",undefined,"network-toolbar"),canvas=element("div",undefined,"network-canvas");
    const svg=svgElement("svg",{role:"group","aria-label":title,tabindex:"0"});
    svg.append(svgElement("title",{},title),svgElement("desc",{},"Arrows point from subject to object. Use the text index for exact statements. Use the zoom and fit controls or drag empty canvas to pan."));
    const markerPrefix=classMap?"class-network":"record-network",defs=svgElement("defs");
    for(const category of ["normal","incoming","outgoing","evidence"]){
      const marker=svgElement("marker",{id:markerPrefix+"-"+category,viewBox:"0 0 10 10",refX:9,refY:5,markerWidth:6,markerHeight:6,orient:"auto"});
      marker.append(svgElement("path",{class:"network-arrow "+category,d:"M 0 0 L 10 5 L 0 10 z"}));defs.append(marker);
    }
    svg.append(defs);
    const lines=svgElement("g",{class:"network-lines"}),items=svgElement("g",{class:"network-items"});svg.append(lines,items);
    const connected=new Set(focus?[focus]:[]),parallel=new Map(),edgeElements=[],drawnEdges=[],
      routeBoxes=[...layout.positions.values()].map(point=>boxOf(point,6)),occupied=[...layout.positions.values()].map(point=>boxOf(point,5));
    for(const edge of edges){
      if(focus&&edge.subject===focus)connected.add(edge.object);
      if(focus&&edge.object===focus)connected.add(edge.subject);
      const key=JSON.stringify([edge.subject,edge.object].sort());if(!parallel.has(key))parallel.set(key,[]);parallel.get(key).push(edge);
    }
    for(const group of parallel.values())group.forEach((edge,index)=>{
      const source=layout.positions.get(edge.subject),target=layout.positions.get(edge.object);if(!source||!target)return;
      const sign=edge.subject<=edge.object?1:-1,offset=(index-(group.length-1)/2)*36*sign,geometry=edgeGeometry(source,target,offset,index,routeBoxes);
      drawnEdges.push({edge,geometry});
      const minX=Math.min(layout.x??0,...geometry.samples.map(point=>point.x-8)),minY=Math.min(layout.y??0,...geometry.samples.map(point=>point.y-8));
      layout.width=Math.max((layout.x??0)+layout.width,...geometry.samples.map(point=>point.x+8))-minX;
      layout.height=Math.max((layout.y??0)+layout.height,...geometry.samples.map(point=>point.y+8))-minY;
      layout.x=minX;layout.y=minY;
    });
    for(const {edge,geometry} of drawnEdges){
      const category=edge.evidence?"evidence":focus&&edge.object===focus?"incoming":focus&&edge.subject===focus?"outgoing":"normal";
      const line=svgElement("g",{class:"network-statement "+category+(focus&&edge.subject!==focus&&edge.object!==focus?" dim":"")});
      line.append(svgElement("title",{},edge.subject+" → "+edge.predicate+" → "+edge.object),
        svgElement("path",{class:"network-edge "+category,d:geometry.d,"marker-end":"url(#"+markerPrefix+"-"+category+")"}));
      const label=placePredicate(layout,geometry,predicateLabel(edge.predicate),occupied);
      if(label){
        if(label.leader)line.append(svgElement("line",{class:"network-label-leader",x1:label.leader.x,y1:label.leader.y,x2:label.x,y2:label.y}));
        line.append(svgLabel(label.lines,label.x,label.y-(label.lines.length-1)*7+4,"network-predicate"));
      }
      lines.append(line);edgeElements.push({edge,line,category});
    }
    const glyph={class:"◇",root:"◎",related:"◈",evidence:"●",both:"↔",inbound:"←",outbound:"→",isolated:"○"};
    for(const node of nodes){
      const point=layout.positions.get(node.id),category=node.category??"class",tone=[...node.type].reduce((sum,char)=>sum+char.charCodeAt(0),0)%4;
      const group=svgElement("g",{class:"network-node "+category+(node.role?" class-"+node.role:"")+(category==="related"?" tone-"+tone:"")+(node.id===focus?" focused":focus&&!connected.has(node.id)?" dim":""),
        transform:`translate(${point.x-NODE_W/2} ${point.y-NODE_H/2})`});
      const titleLines=labelLines(node.label,17);
      group.append(svgElement("rect",{width:NODE_W,height:NODE_H,rx:12}),
        svgElement("circle",{class:"network-glyph-bg",cx:17,cy:20,r:10}),
        svgElement("text",{class:"network-glyph",x:17,y:24,"text-anchor":"middle"},glyph[node.role??category]??"◇"),
        svgLabel(titleLines,33,titleLines.length===1?30:22,"network-label","start"),
        svgLabel([shorten(node.type,23)],33,titleLines.length===1?49:58,"network-type","start"),
        svgElement("title",{},node.label+" · "+node.type+" · "+node.id));
      if(node.action){
        group.setAttribute("role","button");group.setAttribute("tabindex","0");group.setAttribute("aria-label",(classMap?"Focus class ":"Open record ")+node.label);
        if(classMap){group.dataset.klass=node.id;group.setAttribute("aria-pressed",String(node.id===focus));}else group.dataset.record=node.id;
        group.addEventListener("click",node.action);
        group.addEventListener("keydown",event=>{if(event.key==="Enter"||event.key===" "){event.preventDefault();event.stopPropagation?.();node.action();}});
      }
      const active=on=>{
        for(const item of edgeElements){
          const related=item.edge.subject===node.id||item.edge.object===node.id;
          item.line.setAttribute("class","network-statement "+item.category+(on?(related?" highlight":" dim"):focus&&item.edge.subject!==focus&&item.edge.object!==focus?" dim":""));
        }
      };
      group.addEventListener("pointerenter",()=>active(true));group.addEventListener("pointerleave",()=>active(false));
      group.addEventListener("focus",()=>active(true));group.addEventListener("blur",()=>active(false));
      items.append(group);
    }
    const fullView=()=>({x:layout.x??0,y:layout.y??0,w:layout.width,h:layout.height});
    const apply=()=>{
      const view=viewport.view??fullView();
      svg.setAttribute("viewBox",[view.x,view.y,view.w,view.h].join(" "));
      zoomLabel.textContent=Math.round(layout.width/view.w*100)+"%";
    };
    const zoom=factor=>{
      viewport.followFocus=false;
      const old=viewport.view??fullView();
      const width=Math.max(96,Math.min(layout.width*2,old.w*factor)),ratio=width/old.w,height=old.h*ratio;
      viewport.view={x:old.x+(old.w-width)/2,y:old.y+(old.h-height)/2,w:width,h:height};apply();
    };
    const fit=()=>{viewport.followFocus=false;viewport.view=null;apply();};
    const pan=(dx,dy)=>{
      viewport.followFocus=false;
      const view=viewport.view??fullView();
      viewport.view={...view,x:view.x+dx,y:view.y+dy};apply();
    };
    const zoomLabel=element("span","","fact");
    const minus=button("−",()=>zoom(1.25)),plus=button("+",()=>zoom(.8));
    minus.setAttribute("aria-label","Zoom out");plus.setAttribute("aria-label","Zoom in");
    if(classMap){
      const quick=element("select",undefined,"class-quick");quick.dataset.classQuick="true";quick.setAttribute("aria-label","Focus a class");
      const labels=new Map();for(const node of nodes)labels.set(node.label,(labels.get(node.label)??0)+1);
      quick.append(new Option("Choose a class",""),...nodes.map(node=>new Option(labels.get(node.label)>1?node.label+" · "+node.id:node.label,node.id)));
      quick.value=focus;quick.addEventListener("change",()=>{
        if(quick.value===focus)return;
        if(!quick.value){if(focus)selectClass(focus);return;}
        nodes.find(node=>node.id===quick.value)?.action?.();
      });toolbar.append(quick);
    }else toolbar.append(element("span","Drag to pan · Ctrl + scroll to zoom","fact network-toolbar-hint"));
    const up=button("↑",()=>pan(0,-(viewport.view?.h??layout.height)/5),"pan-touch"),down=button("↓",()=>pan(0,(viewport.view?.h??layout.height)/5),"pan-touch");
    up.setAttribute("aria-label","Pan up");down.setAttribute("aria-label","Pan down");
    toolbar.append(up,down,minus,zoomLabel,plus,button("Fit",fit));
    svg.addEventListener("keydown",event=>{
      if(event.key==="+"||event.key==="="){event.preventDefault();zoom(.8);}
      else if(event.key==="-"){event.preventDefault();zoom(1.25);}
      else if(event.key==="0"){event.preventDefault();fit();}
      else if(["ArrowLeft","ArrowRight","ArrowUp","ArrowDown"].includes(event.key)){
        event.preventDefault();const size=(viewport.view?.w??layout.width)/12;
        pan(event.key==="ArrowLeft"?-size:event.key==="ArrowRight"?size:0,event.key==="ArrowUp"?-size:event.key==="ArrowDown"?size:0);
      }
    });
    svg.addEventListener("wheel",event=>{if(event.ctrlKey){event.preventDefault();zoom(event.deltaY<0?.8:1.25);}},{passive:false});
    let drag=null;
    svg.addEventListener("pointerdown",event=>{
      if(event.button!==0||event.target.closest?.(".network-node"))return;
      drag={id:event.pointerId,x:event.clientX,y:event.clientY};svg.setPointerCapture?.(event.pointerId);
    });
    svg.addEventListener("pointermove",event=>{
      if(!drag||drag.id!==event.pointerId)return;
      const bounds=svg.getBoundingClientRect(),view=viewport.view??{w:layout.width,h:layout.height};
      if(bounds.width&&bounds.height)pan((drag.x-event.clientX)*view.w/bounds.width,(drag.y-event.clientY)*view.h/bounds.height);
      drag={id:drag.id,x:event.clientX,y:event.clientY};
    });
    for(const name of ["pointerup","pointercancel","lostpointercapture"])svg.addEventListener(name,()=>{drag=null;});
    canvas.append(svg);wrap.append(toolbar,canvas);
    const legend=element("div",undefined,"network-legend");
    for(const [category,label] of [["incoming","Incoming"],["outgoing","Outgoing"],["evidence","Evidence reference"]]){
      if(category==="evidence"&&!edges.some(edge=>edge.evidence)||category!=="evidence"&&!focus)continue;
      const item=element("span",label,"legend-"+category);legend.append(item);
    }
    if(classMap){
      for(const [role,label] of [["both","Incoming & outgoing"],["inbound","Incoming only"],["outbound","Outgoing only"],["isolated","No relationships"]]){
        if(nodes.some(node=>node.role===role))legend.append(element("span",label,"legend-class-"+role));
      }
    }
    if(legend.childElementCount)wrap.append(legend);
    if(!classMap&&nodes.length>24&&viewport.followFocus===undefined)viewport.followFocus=Boolean(focus);
    if((classMap||nodes.length>24)&&focus&&typeof ResizeObserver!=="undefined"){
      viewport.observer=new ResizeObserver(()=>{
        if(!viewport.followFocus)return;
        const bounds=svg.getBoundingClientRect();if(!bounds.width||!bounds.height)return;
        viewport.view=focusViewport(layout,focus,bounds.width,bounds.height);apply();
      });viewport.observer.observe(svg);
    }
    apply();return wrap;
  }

  function recordLabel(record){
    const id=record["@id"];
    const possible=candidates(id);
    const listed=possible.length===1?currentRows().filter(row=>row.surface==="resources"&&row.id===id&&row.label!==id&&sameProvider(row,possible[0])):[];
    if(listed.length===1)return listed[0].label;
    for(const key of ["http://www.w3.org/2000/01/rdf-schema#label","http://www.w3.org/2004/02/skos/core#prefLabel","https://schema.org/name"]){
      const label=record[key]?.[0]?.["@value"];
      if(typeof label==="string"&&label.trim()&&label.length<=180)return label;
    }
    let label=lastTerm(id);try{label=decodeURIComponent(label);}catch{}
    label=label.replace(/\.[a-z0-9]{1,8}$/i,"").replaceAll("-"," ").replaceAll("_"," ");
    if(/^[a-f0-9 ]{24,}$/i.test(label)||label.length>60){
      const type=Array.isArray(record["@type"])?record["@type"].map(lastTerm)[0]:null;
      return type||"Native record";
    }
    return label.charAt(0).toUpperCase()+label.slice(1);
  }
  function recordType(record,fallback){
    return Array.isArray(record["@type"])?record["@type"].filter(value=>typeof value==="string").map(lastTerm).join(", ")||fallback:fallback;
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
  function mayOpenRelated(id,documentValue){
    return Boolean(canonicalRecord(id)&&graph?.document===documentValue&&recordIntent===documentValue["@id"]&&graph.dependencies.every(currentRow)&&candidates(id).length===1);
  }
  function relatedRecordButton(record,documentValue){
    const label=recordLabel(record),available=mayOpenRelated(record["@id"],documentValue),
      action=button(label,()=>{if(mayOpenRelated(record["@id"],documentValue))openRecord(record["@id"]);});
    action.disabled=!available;action.dataset.record=record["@id"];action.title=available?"Open the current description":"No unique available description template";return action;
  }
  function evidenceList(edge,documentValue){
    const refs=evidenceRefs(edge.node),section=element("div",undefined,"evidence-list");
    let index=0;
    const show=()=>{
      const page=pageOf(refs,index,EVIDENCE_PAGE_SIZE);index=page.page;
      section.replaceChildren(element("p","Evidence references ("+refs.length+")","fact"));
      for(const ref of page.items)section.append(relatedRecordButton(ref,documentValue));
      if(page.last){
        const controls=relationControls(page,refs.length,delta=>{index+=delta;return show();});
        section.append(controls);return controls;
      }
    };
    if(refs.length)show();
    return section;
  }

  function graphVisualKey(){
    return JSON.stringify(currentRows().filter(row=>row.surface==="resources"||row.surface==="resource_templates").map(row=>[row.key,row.digest]));
  }
  function refreshGraphPresentation(){
    if(tab==="ontology"&&graph?.document&&graph.dependencies.every(currentRow)&&graph.visualKey!==graphVisualKey())renderGraph(graph.document);
  }
  function renderGraph(documentValue){
    const panel=$("graph-content"),allEdges=graphEdges(documentValue);
    if(graph?.document===documentValue)graph.visualKey=graphVisualKey();
    const page=pageOf(allEdges,graphPage,GRAPH_PAGE_SIZE);graphPage=page.page;
    const edges=page.items,root=documentValue["@id"],records=new Map(),links=[];
    const attach=(record,category)=>{
      const id=record["@id"],existing=records.get(id);
      if(existing&&(existing.category==="root"||existing.category==="related"&&category==="evidence"))return;
      const open=category!=="root"&&mayOpenRelated(id,documentValue);
      records.set(id,{id,label:recordLabel(record),type:recordType(record,category==="evidence"?"Evidence reference":"Record mention"),category,
        action:open?()=>{if(mayOpenRelated(id,documentValue))openRecord(id);}:null});
    };
    attach(documentValue,"root");
    for(const edge of edges){
      const id=edge.node["@id"],evidence=edge.predicate===RDF_SOURCE;attach(edge.node,evidence?"evidence":"related");
      links.push({subject:edge.reverse?id:root,object:edge.reverse?root:id,predicate:edge.predicate,evidence});
      for(const ref of evidenceRefs(edge.node).slice(0,EVIDENCE_PAGE_SIZE)){
        attach(ref,"evidence");links.push({subject:id,object:ref["@id"],predicate:RDF_SOURCE,evidence:true});
      }
    }
    recordViewport??={};
    const diagram=networkExplorer([...records.values()],links,{focus:root,viewport:recordViewport,title:"Directed record relationships"});
    const inspector=element("aside",undefined,"network-inspector");
    inspector.append(element("p","Selected record","eyebrow"),element("h3",recordLabel(documentValue)),element("p",recordType(documentValue,"Native record"),"fact"),
      element("p",counted(allEdges.filter(edge=>edge.reverse).length,"incoming statement")+" · "+counted(allEdges.filter(edge=>!edge.reverse).length,"outgoing statement"),"fact"));
    if(!edges.length)inspector.append(element("p","No relationships are present in this description.","muted"));
    else inspector.append(element("p","Related records are mentions. Open a supported node to check it independently.","muted"));
    if(page.last)inspector.append(element("p","Showing relationships "+pageLabel(page,allEdges.length),"fact"));
    const layout=element("div",undefined,"network-layout");layout.append(diagram,inspector);
    const facts=element("details",undefined,"record-facts");facts.append(element("summary","Relationship text index ("+allEdges.length+")"));
    for(const edge of edges){
      const fact=element("article",undefined,"record-statement"),line=element("div",undefined,"statement-line");
      const rootLabel=element("span",recordLabel(documentValue),"record-root-label"),other=relatedRecordButton(edge.node,documentValue),
        predicate=element("span",predicateLabel(edge.predicate)+" →","statement-predicate");
      if(edge.reverse)line.append(other,predicate,rootLabel);else line.append(rootLabel,predicate,other);
      fact.append(line,element("p",recordType(edge.node,"Related record mention"),"fact"));
      const exact=element("details");exact.append(element("summary","Exact statement"),
        element("p",(edge.reverse?edge.node["@id"]:root)+" → "+(edge.reverse?root:edge.node["@id"]),"uri"),element("p",edge.predicate,"uri"));
      const refs=evidenceRefs(edge.node);
      if(refs.length){
        if(refs.length>EVIDENCE_PAGE_SIZE)fact.append(element("p","The map shows the first "+EVIDENCE_PAGE_SIZE+" evidence references. All "+refs.length+" are in the text index.","muted"));
        fact.append(evidenceList(edge,documentValue));exact.append(jsonBlock("Exact related node",edge.node));
      }
      fact.append(exact);facts.append(fact);
    }
    const oldFacts=panel.querySelector(".record-facts")?.open;
    facts.open=Boolean(oldFacts);
    const controls=page.last?relationControls(page,allEdges.length,delta=>{graphPage+=delta;recordViewport?.observer?.disconnect();recordViewport=null;return renderGraph(documentValue);}):null;
    const focused=document.activeElement?.dataset?.record;
    panel.replaceChildren(...(controls?[controls]:[]),layout,facts,jsonBlock("Original JSON-LD",documentValue));
    if(focused)[...panel.querySelectorAll("[data-record]")].find(node=>node.dataset.record===focused)?.focus({preventScroll:true});
    $("graph-heading").textContent=recordLabel(documentValue);
    return controls;
  }

  function setTab(next,push=true,keepRecord=false){
    if(!tabs.includes(next))return;
    if(!keepRecord&&recordIntent)backToPairs(false);
    if(push){const hash=next==="capabilities"?"":"#"+next;if(window.location.hash!==hash)history.pushState(null,"","/catalog"+hash);}
    tab=next;
    for(const name of tabs){
      const control=$("tab-"+name),active=name===tab;
      control.setAttribute("aria-selected",String(active));control.tabIndex=active?0:-1;
    }
    $("inventory").hidden=tab==="ontology";
    $("inventory").setAttribute("aria-labelledby","tab-"+tab);
    $("ontology").hidden=tab!=="ontology";
    if(tab==="contracts"){$("kind").value="";if(selectedKey&&!contractEligible(rows.get(selectedKey)??{})){selectedKey=null;selectedJob=null;clearDetailData();}}
    entryPage=0;
    if(tab!=="ontology"){
      reconcileDetail();
      renderList();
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
    reconcileFilters();
    reconcileDetail();
    if(tab!=="ontology"){
      renderList();renderProfile();
      if(!detail)renderDetail();else if(detail.status==="checking")renderDetail();
      updateCompanionLinks();
      updateAppLinks();
    }else{
      renderPairs();maybeDescribe();refreshGraphPresentation();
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
  for(const [prefix,move] of [["entry",delta=>{entryPage+=delta;renderList();}],["pair",delta=>{pairPage+=delta;renderPairs();}],["provider",delta=>{providerPage+=delta;renderProviders();}]]){
    $(prefix+"-previous").addEventListener("click",()=>move(-1));
    $(prefix+"-next").addEventListener("click",()=>move(1));
  }
  $("back-providers").addEventListener("click",()=>browseProvider(""));
  $("back-contracts").addEventListener("click",()=>browseContract(null));
  $("retry").addEventListener("click",()=>{if(!signedOut){retryDelay=1000;void startStream();}});
  $("open-record").addEventListener("click",()=>openRecord($("record").value));
  $("record").addEventListener("keydown",event=>{if(event.key==="Enter")openRecord($("record").value);});
  $("back-pairs").addEventListener("click",()=>{backToPairs();$("class-provider").focus();});
  $("record-back").addEventListener("click",()=>{if(!$("record-back").disabled&&recordTrail[recordTrailIndex]===recordIntent)history.back();});
  $("record-forward").addEventListener("click",()=>{if(!$("record-forward").disabled&&recordTrail[recordTrailIndex]===recordIntent)history.forward();});
  function restoreLocation(){
    const record=fragmentRecord();
    if(record){openRecord(record,false);return;}
    backToPairs(false);
    setTab(window.location.hash==="#contracts"?"contracts":window.location.hash==="#ontology"?"ontology":"capabilities",false);
  }
  $("class-provider").addEventListener("change",()=>{preferredClassProvider=$("class-provider").value;classFocus="";classPage=0;declarationEdgePage=0;classViewport?.observer?.disconnect();classViewport=null;renderClassOverview(pairRows());});
  window.addEventListener("hashchange",restoreLocation);
  window.addEventListener("popstate",restoreLocation);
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
    if(event.persisted&&!signedOut){restoreLocation();void startStream();}
  });
  restoreLocation();
  void startStream();
})();
