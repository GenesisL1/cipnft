/* CIPNFT research workbench: live metadata, wallet setup and protocol guide. */
(function () {
  "use strict";
  const C = window.CIPNFT, U = window.UI;
  const { h, $ } = U;
  let items = [];
  const root = $("#home-listings");

  function renderListings() {
    const query = $("#dashboard-search").value.trim().toLowerCase();
    const mode = $("#dashboard-mode").value;
    const rows = items.filter(cap => (!query || String(cap.title || "").toLowerCase().includes(query) || String(cap.tokenId).includes(query.replace(/^#/, ""))) && (mode === "all" || Number(cap.encMode) === Number(mode)));
    if (!rows.length) {
      root.replaceChildren(U.emptyState({title: items.length ? "No matching capsules" : "No capsules are listed yet", body:items.length ? "Try a different title, capsule number, or encryption mode." : "Sealed research appears here when its owner lists it for sale.", action:items.length ? null : h("a",{class:"btn btn-secondary",href:"./mint.html#seal",text:"Create a capsule"})}));
      return;
    }
    const table = h("table",{class:"research-table"},
      h("thead",null,h("tr",null,["Research capsule","Encryption","Content","Price", ""].map((text,i)=>h("th",{scope:"col",class:i===4?"table-action-head":null,text:i===4?"Details":text})))),
      h("tbody",null,rows.map(cap => {
        const erased = cap.erased || cap.eraseActive;
        return h("tr",null,
          h("td",null,h("div",{class:"research-title-cell"},h("span",{class:"research-file"},U.icon("doc")),h("div",{class:"research-name"},h("a",{href:`./marketplace.html#capsule-${cap.tokenId}`,title:cap.title || "Untitled",text:cap.title || "Untitled"}),h("span",{class:"research-meta",text:`#${cap.tokenId} · ${C.shortAddr(cap.owner)}`})))),
          h("td",{class:"table-mode"},U.modeTag(cap.encMode)),
          h("td",{class:"table-content"},h("span",{class:erased?"erased-note":null,text:erased?"Data erased":U.bytesText(U.contentBytes(cap.cipherLen))})),
          h("td",{class:"table-price"},U.amount(cap.priceWei)),
          h("td",{class:"table-action"},h("a",{class:"btn btn-secondary btn-sm",href:`./marketplace.html#capsule-${cap.tokenId}`,"aria-label":`Inspect capsule ${cap.tokenId}`,text:"Inspect"})));
      })));
    root.replaceChildren(table);
  }
  async function loadListings() {
    root.setAttribute("aria-busy","true");
    $("#dashboard-search").disabled = true;
    $("#dashboard-mode").disabled = true;
    try {
      const res = await C.getListedLatest(0,8);
      items = res.items;
      $("#listed-total").textContent = String(res.total);
      $("#listed-note").textContent = "Public listings on GenesisL1";
      renderListings();
    } catch (e) {
      $("#listed-total").textContent = "—";
      $("#listed-note").textContent = "Listings temporarily unavailable";
      root.replaceChildren(U.emptyState({title:"Listings could not be loaded",body:"The public RPC did not return the listings. Retry or open the marketplace.",action:h("div",{class:"cluster"},h("button",{class:"btn btn-secondary",type:"button",text:"Try again",on:{click:loadListings}}),h("a",{class:"inline-link",href:"./marketplace.html",text:"Open marketplace"}))}));
    } finally {
      $("#dashboard-search").disabled = false;
      $("#dashboard-mode").disabled = false;
      root.removeAttribute("aria-busy");
    }
  }
  let workspaceRender = 0;
  async function renderWorkspace() {
    const renderId = ++workspaceRender;
    const addr = C.state.address;
    const ks = addr ? await C.keyStatus().catch(()=>null) : null;
    if (renderId !== workspaceRender) return;
    const done = [!!addr,!!(ks && (ks.classic.local || ks.pqc.local)),!!(ks && (ks.classic.ready || ks.pqc.ready)),!!(addr && C.state.tosAcceptedCurrent)];
    ["wallet","local","register","terms"].forEach((name,i)=>{
      const li = $("#setup-"+name);li.classList.toggle("is-done",done[i]);
      li.querySelector("span").textContent = done[i] ? "✓" : String(i+1);
    });
    $("#setup-progress").textContent = `${done.filter(Boolean).length} / 4`;
    $("#vault-state").textContent = addr ? C.shortAddr(addr) : "Wallet not connected";
    $("#vault-welcome-title").textContent = addr ? "Your workspace is connected." : "Your research. Your workspace.";
    $("#vault-welcome-copy").textContent = addr ? "Open your vault to manage research capsules, incoming offers, purchases, and access keys." : "Connect your wallet to manage capsules, encryption keys, and deals. Public research listings are available to everyone.";
    const actions = $("#vault-action");
    if (addr) actions.replaceChildren(h("a",{class:"btn btn-primary",href:"./mint.html",text:"Open your vault"}),h("a",{class:"inline-link",href:"./mint.html#keys",text:"Manage keys"}));
    else {
      const b = h("button",{class:"btn btn-primary",type:"button",text:"Connect wallet"});
      b.addEventListener("click",()=>U.connect(b));
      actions.replaceChildren(b,h("a",{class:"inline-link",href:"./mint.html",text:"View setup guide"}));
    }
  }
  const guideButtons = Array.from(document.querySelectorAll("[data-guide]"));
  function selectGuide(id,focus=false) {
    if (!["overview","security","exchange"].includes(id)) id="overview";
    guideButtons.forEach(b=>{
      const selected=b.dataset.guide===id;
      b.setAttribute("aria-selected",String(selected));b.tabIndex=selected?0:-1;
      $("#guide-"+b.dataset.guide).hidden=!selected;
      if(selected && focus)b.focus();
    });
  }
  guideButtons.forEach((b,index)=>{
    b.addEventListener("click",()=>selectGuide(b.dataset.guide));
    b.addEventListener("keydown",e=>{
      let i=index;
      if(e.key==="ArrowRight")i=(index+1)%guideButtons.length;
      else if(e.key==="ArrowLeft")i=(index+guideButtons.length-1)%guideButtons.length;
      else if(e.key==="Home")i=0;
      else if(e.key==="End")i=guideButtons.length-1;
      else return;
      e.preventDefault();selectGuide(guideButtons[i].dataset.guide,true);
    });
  });
  function onHash() {
    const hash=location.hash.slice(1);
    if(["security","exchange","transfer-title"].includes(hash)){
      selectGuide(hash==="transfer-title"?"exchange":hash);
      $("#protocol-guide").scrollIntoView({block:"start"});
    }
  }
  window.addEventListener("hashchange",onHash);
  $("#dashboard-search").addEventListener("input",renderListings);
  $("#dashboard-mode").addEventListener("change",renderListings);
  $("#dashboard-refresh").addEventListener("click",()=>U.run($("#dashboard-refresh"),"",loadListings));
  $("#dashboard-connect").addEventListener("click",e=>U.connect(e.currentTarget));
  U.onWallet(renderWorkspace);
  onHash();
  U.start("dashboard",async()=>{await Promise.allSettled([loadListings(),renderWorkspace()]);});
})();
