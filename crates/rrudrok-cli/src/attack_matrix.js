// Enhance ordinary report links. Without JavaScript all techniques and evidence remain reachable.
(() => {
  const drawer = document.querySelector("dialog");
  if (!drawer || typeof drawer.showModal !== "function") return;
  const body = drawer.querySelector(".contents");
  const close = drawer.querySelector(".close");
  const indexes = new Map([...document.querySelectorAll(".index")].map(el => [el.id, el]));
  const cards = [...document.querySelectorAll(".cell")];
  for (const tactic of document.querySelectorAll(".tactic")) {
    const entries=[...tactic.querySelectorAll(".cell")];
    for(const parent of entries.filter(item=>!item.classList.contains("child"))){
      const children=entries.filter(item=>item.hash.startsWith(parent.hash+"."));
      if(!children.length) continue;
      const family=element("div",undefined,"family");
      const toggle=element("button",undefined,"group-toggle");
      parent.before(family);family.append(parent,toggle);
      const update=open=>{
        for(const child of children)child.hidden=!open;
        toggle.textContent=(open?"▾":"▸")+" "+children.length;
        toggle.setAttribute("aria-expanded",String(open));
        toggle.setAttribute("aria-label",parent.querySelector("b").textContent+" 하위 기법 "+(open?"접기":"펼치기"));
      };
      update(children.some(c=>!c.classList.contains("empty")));
      toggle.addEventListener("click",()=>update(toggle.getAttribute("aria-expanded")!=="true"));
    }
  }
  const techniques = id => cards.filter(card => card.hash === "#" + id);
  function element(tag, text, cls) {
    const el = document.createElement(tag);
    if (text !== undefined) el.textContent = text;
    if (cls) el.className = cls;
    return el;
  }
  function box(title, text, cls) {
    const part = element("section", undefined, "box " + (cls || ""));
    part.append(element("h3", title),element("p", text));
    body.append(part);
  }
  function show(index, active) {
    const items = [...index.querySelectorAll('li a')].map(a => document.getElementById(a.hash.slice(1))).filter(Boolean);
    const row = items.includes(active) ? active : items[0];
    const tag = row?.querySelector(".badge");
    const title = index.querySelector("h3").textContent;
    const [id, ...parts] = title.split(" · ");
    body.replaceChildren();
    body.append(element("span", id + " · " + (tag?.textContent || (index.querySelector(".criteria")?.children.length?"일치 기록 없음":"판정 범위 밖")),"badge " + (tag?.classList[1] || "empty")));
    body.append(element("span", "  " + techniques(index.id).map(card => card.closest(".tactic").dataset.name).join(" · "), "meta"));
    const h = element("h2",parts.join(" · "));h.id = "drawer-heading";body.append(h);
    if (!drawer.open) drawer.showModal();
    if (!row) {
      box(index.querySelector(".criteria")?.children.length?"어떤 근거가 필요한가":"판정 범위", index.querySelector("p")?.textContent || "출처가 확인된 행동 기록이 필요합니다.");
      for(const note of index.querySelectorAll(".rule-alternative,.capture-note"))body.append(note.cloneNode(true));
      const criteria=index.querySelector(".criteria");
      if(criteria?.children.length){body.append(criteria.cloneNode(true));box("이번 분석","선택한 범위에서 이 조건을 모두 충족하는 연결을 찾지 못했습니다.");}
      drawer.scrollTop=0;return;
    }
    const scope=row.closest(".scope");
    body.append(element("p",scope.querySelector(":scope > h3").textContent + " · " + scope.querySelector(":scope > small").textContent,"meta"));
    // Only a uniquely identified Pod justifies sibling technique navigation.
    if(scope.dataset.pod){
      const chips=element("nav",undefined,"chips");chips.setAttribute("aria-label","같은 파드에서 찾은 기법");
      const unique=new Map();
      for(const other of scope.querySelectorAll(".evidence")){const link=other.querySelector("h4 a");if(!unique.has(link.hash))unique.set(link.hash,other);}
      for(const [hash,other] of unique){
        const chip=element("button",hash.slice(6),"chip"+(hash.slice(1)===index.id?" active":""));
        chip.addEventListener("click",()=>show(indexes.get(hash.slice(1)),other));chips.append(chip);
      }
      body.append(chips);
    }
    if(items.length>1){
      const label=element("label","근거 기록 선택 ("+items.length+"건)","record-choice");
      const select=document.createElement("select");
      for(const [i,item] of items.entries()){
        const option=element("option",(i+1)+". "+item.closest(".scope").querySelector("h3").textContent+" · "+item.querySelector(".behavior").textContent);
        option.value=item.id;option.selected=item===row;select.append(option);
      }
      select.addEventListener("change",()=>show(index,document.getElementById(select.value)));label.append(select);body.append(label);
    }
    box("관측한 행동",row.querySelector(".behavior").textContent);
    body.append(element("h3","메모리에서 따라간 근거","section-title"));
    body.append(row.querySelector(".steps").cloneNode(true));
    const checks=element("details",undefined,"box");
    checks.append(element("summary","판정 조건 확인"),row.querySelector(".checks").cloneNode(true));body.append(checks);
    const locations=row.querySelector(".locations").cloneNode(true);locations.classList.add("box");body.append(locations);
    box("판정 범위와 한계",row.querySelector(".assessment").textContent,"limit");
    drawer.scrollTop=0;
  }
  document.addEventListener("click",ev=>{
    const link=ev.target.closest('a[href^="#"]');if(!link || ev.button!==0 || ev.ctrlKey || ev.metaKey || ev.shiftKey || ev.altKey)return;
    const target=document.getElementById(link.hash.slice(1));
    const index=target?.matches(".index")?target:target?.matches(".evidence")?indexes.get(target.querySelector("h4 a").hash.slice(1)):null;
    if(!index)return;ev.preventDefault();show(index,target);
  });
  close.addEventListener("click",()=>drawer.close());
  drawer.addEventListener("click",ev=>{if(ev.target===drawer && ev.clientX<drawer.getBoundingClientRect().left)drawer.close();});
  let focusedChain = null;
  for (const btn of document.querySelectorAll(".chain-focus")) {
    const card = btn.closest(".chain-card");
    btn.addEventListener("click", () => {
      if (focusedChain === card) {
        focusedChain = null;
        for (const c of cards) c.classList.remove("chain-dim", "chain-hit");
        btn.textContent = "Matrix 강조";
        return;
      }
      focusedChain = card;
      for (const b of document.querySelectorAll(".chain-focus")) b.textContent = "Matrix 강조";
      btn.textContent = "강조 해제";
      const wanted = new Set((card.dataset.techniques || "").split(",").filter(Boolean));
      for (const c of cards) {
        const id = c.hash.slice(6);
        const hit = wanted.has(id);
        c.classList.toggle("chain-hit", hit);
        c.classList.toggle("chain-dim", !hit);
        if (hit && c.hidden) {
          const prevToggle = c.closest(".tactic")?.querySelectorAll(".group-toggle");
          if (prevToggle) {
            for (const gt of prevToggle) {
              if (c.hash.startsWith(gt.previousElementSibling?.hash + ".") && gt.getAttribute("aria-expanded") !== "true") {
                gt.click();
              }
            }
          }
        }
      }
    });
  }
})();
