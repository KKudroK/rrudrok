(() => {
  const dataEl = document.getElementById("matrix-data");
  if (!dataEl) return;
  const payload = JSON.parse(dataEl.textContent || "{}");
  const techniques = payload.techniques || {};
  const chains = payload.chains || [];

  const drawer = document.querySelector("dialog");
  if (!drawer || typeof drawer.showModal !== "function") return;
  const body = drawer.querySelector(".contents");
  const close = drawer.querySelector(".close");
  const cards = [...document.querySelectorAll(".cell")];

  function el(tag, text, cls) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (cls) node.className = cls;
    return node;
  }

  for (const tactic of document.querySelectorAll(".tactic")) {
    const entries = [...tactic.querySelectorAll(".cell")];
    for (const parent of entries.filter(item => !item.classList.contains("child"))) {
      const pid = parent.dataset.tech;
      const children = entries.filter(item => item.dataset.tech.startsWith(pid + "."));
      if (!children.length) continue;
      const family = el("div", null, "family");
      const toggle = el("button", null, "group-toggle");
      toggle.type = "button";
      parent.before(family);
      family.append(parent, toggle);
      const update = open => {
        for (const child of children) child.hidden = !open;
        toggle.textContent = (open ? "▾ " : "▸ ") + children.length;
        toggle.setAttribute("aria-expanded", String(open));
        toggle.setAttribute("aria-label", pid + " 하위 기법 " + (open ? "접기" : "펼치기"));
      };
      update(children.some(c => !c.classList.contains("empty")));
      toggle.addEventListener("click", () => update(toggle.getAttribute("aria-expanded") !== "true"));
    }
  }

  function renderFormula(f) {
    const wrap = el("section", null, "box formula-box");
    const head = el("div", null, "formula-head");
    head.append(
      el("h3", "판정 공식 & 변수 실제값"),
      el("span", f.passed ? "PASS · 조건 충족" : "미충족 / 대기", "badge " + (f.passed ? "seen" : "empty"))
    );
    wrap.append(head);

    const exprRow = el("div", null, "formula-expr");
    exprRow.append(el("code", "조건식: " + (f.expression || "—")));
    wrap.append(exprRow);

    if (f.analysis_summary) {
      wrap.append(el("p", f.analysis_summary, "formula-summary"));
    }

    const list = el("div", null, "term-list");
    for (const t of (f.terms || [])) {
      const card = el("div", null, "term-card " + (t.met ? "term-met" : "term-miss"));
      const top = el("div", null, "term-top");
      top.append(
        el("span", t.var, "var-pill"),
        el("strong", t.title),
        el("span", t.met ? "✓ 참" : "✗ 미충족", "term-state")
      );
      card.append(top);
      card.append(el("div", "규칙: " + t.rule, "term-rule"));
      const actual = el("div", null, "term-actual");
      actual.append(el("span", t.origin === "archived" ? "저장된 실제 값 " : "실제 값 ", "term-k"), el("code", t.actual));
      card.append(actual);
      if (t.source) {
        card.append(el("div", "출처: " + t.source, "term-src"));
      }
      list.append(card);
    }
    wrap.append(list);
    return wrap;
  }

  function openTechnique(id, recordIndex = 0) {
    const t = techniques[id];
    if (!t) return;
    body.replaceChildren();

    const statusText = t.status === "seen" ? "관측됨" : t.status === "pending" ? "추가 근거 필요" : (t.native_rule ? "미검출" : "판정 범위 밖");
    body.append(
      el("span", t.id + " · " + statusText, "badge " + t.status),
      el("span", "  " + (t.tactics || []).join(" · "), "meta")
    );
    const heading = el("h2", t.name);
    heading.id = "drawer-heading";
    body.append(heading);

    const recs = t.records || [];
    if (!recs.length) {
      const tf = t.template_formula || {};
      body.append(renderFormula(tf));
      if (t.diagnostics && t.diagnostics.length) {
        const dbox = el("section", null, "box");
        dbox.append(el("h3", "수집한 감사 기록"));
        const ul = el("ul", null, "checks");
        for (const d of t.diagnostics) {
          ul.append(el("li", d.node + " · " + d.label + " — " + d.reason));
        }
        dbox.append(ul);
        body.append(dbox);
      }
      const refLink = el("p", null, "meta");
      const a = el("a", "MITRE ATT&CK v20 공식 기법 정의 ↗");
      a.href = t.url;
      a.target = "_blank";
      a.rel = "noreferrer";
      refLink.append(a);
      body.append(refLink);
      if (!drawer.open) drawer.showModal();
      drawer.scrollTop = 0;
      return;
    }

    const clampedIndex = Math.max(0, Math.min(recordIndex, recs.length - 1));
    const r = recs[clampedIndex];
    body.append(el("p", `${r.scope} · 노드 ${r.node} · 부팅 ${r.boot_id || "미확인"} · 분석 ${r.run_id}`, "meta"));

    if (r.siblings && r.siblings.length > 1) {
      const chips = el("nav", null, "chips");
      for (const sid of r.siblings) {
        const ix = (techniques[sid]?.records || []).findIndex(other => other.pod_uid === r.pod_uid && other.node === r.node && (other.boot_id || null) === (r.boot_id || null));
        if (ix < 0) continue;
        const btn = el("button", sid, "chip" + (sid === id ? " active" : ""));
        btn.type = "button";
        btn.addEventListener("click", () => openTechnique(sid, ix));
        chips.append(btn);
      }
      if (chips.childElementCount > 1) body.append(chips);
    }

    if (recs.length > 1) {
      const label = el("label", `관측 기록 선택 (${recs.length}건)`, "record-choice");
      const sel = document.createElement("select");
      recs.forEach((item, idx) => {
        const opt = el("option", `${idx + 1}. ${item.scope} · ${item.behavior}`);
        opt.value = String(idx);
        opt.selected = idx === clampedIndex;
        sel.append(opt);
      });
      sel.addEventListener("change", () => openTechnique(id, Number(sel.value)));
      label.append(sel);
      body.append(label);
    }

    const summaryBox = el("section", null, "box");
    summaryBox.append(el("h3", "분석 판정 요약"), el("p", r.behavior));
    body.append(summaryBox);

    if (r.formula) {
      body.append(renderFormula(r.formula));
    }

    if (r.steps && r.steps.length) {
      body.append(el("h3", "메모리·커널 교차 추적 단계", "section-title"));
      const ol = el("ol", null, "steps");
      for (const s of r.steps) {
        const li = document.createElement("li");
        li.append(el("h5", s.layer), el("p", s.text), el("code", s.source));
        ol.append(li);
      }
      body.append(ol);
    }

    const relatedChains = chains.filter(c => c.stages.some(s => sameRecord(s, id, r)));
    if (relatedChains.length) {
      const cbox = el("section", null, "box");
      cbox.append(el("h3", `이 기록과 연결된 행동 묶음 (${relatedChains.length}건)`));
      for (const c of relatedChains) {
        const row = el("div", null, "drawer-chain");
        const seq = (c.stages || []).map(s => s.technique_id).join(" · ");
        row.append(el("strong", c.chain_id + " "), el("span", seq));
        const btn = el("button", "Matrix 강조", "mini-btn");
        btn.type = "button";
        btn.addEventListener("click", () => {
          highlightChain(c.chain_id);
          drawer.close();
        });
        row.append(btn);
        cbox.append(row);
      }
      body.append(cbox);
    }

    const det = el("details", null, "box locations");
    det.append(el("summary", "원본 위치와 기록 번호"));
    const dl = document.createElement("dl");
    for (const loc of (r.locations || [])) {
      dl.append(el("dt", loc.label), el("dd", loc.value));
    }
    for (const eid of (r.evidence_ids || [])) {
      dl.append(el("dt", "분석 기록 번호"), el("dd", eid));
    }
    det.append(dl);
    body.append(det);

    const lim = el("section", null, "box limit");
    lim.append(el("h3", "판정 범위와 한계"), el("p", r.limitation));
    body.append(lim);

    if (!drawer.open) drawer.showModal();
    drawer.scrollTop = 0;
  }

  function sameRecord(stage, id, record) {
    return stage.technique_id === id && stage.node === record.node && (stage.boot_id || null) === (record.boot_id || null) &&
      stage.pod_uid === record.pod_uid &&
      stage.evidence_ids.length === record.evidence_ids.length && stage.evidence_ids.every((eid, i) => eid === record.evidence_ids[i]);
  }

  function openChainModal(chainId) {
    const c = chains.find(x => x.chain_id === chainId);
    if (!c) return;
    body.replaceChildren();
    body.append(el("span", c.chain_id + (c.order_status === "partially_ordered" ? " · 일부 기록의 시각 확인" : " · 발생 순서 미확인"), "badge seen"));
    const h = el("h2", (c.tactics || []).join(" · "));
    h.id = "drawer-heading";
    body.append(h);
    body.append(el("p", `노드 ${(c.nodes || []).join(", ")} · 파드 ${(c.pod_uids || []).length}개 · ${(c.stages || []).length}단계`, "meta"));

    const hbtn = el("button", "이 체인 기법을 Matrix에서 강조", "mini-btn");
    hbtn.type = "button";
    hbtn.addEventListener("click", () => {
      highlightChain(c.chain_id);
      drawer.close();
    });
    const actions = el("div", null, "chips");
    actions.append(hbtn);
    body.append(actions);

    body.append(el("h3", "서로 연결된 기록", "section-title"));
    const ol = el("ol", null, "steps");
    for (const s of (c.stages || [])) {
      const li = document.createElement("li");
      const btn = el("button", `${s.technique_id} · ${s.technique_name}`, "chip");
      btn.type = "button";
      const ix = (techniques[s.technique_id]?.records || []).findIndex(r => sameRecord(s, s.technique_id, r));
      btn.disabled = ix < 0;
      btn.addEventListener("click", () => openTechnique(s.technique_id, ix));
      li.append(btn, el("p", `${s.tactic} · ${s.node} · ${s.pod_name || s.pod_uid || "host"}`));
      ol.append(li);
    }
    body.append(ol);

    if (c.pivots && c.pivots.length) {
      const pbox = el("section", null, "box");
      pbox.append(el("h3", "두 기록을 연결한 근거"));
      const ul = el("ul", null, "checks");
      for (const p of c.pivots) {
        ul.append(el("li", `[${p.kind}] 기록 ${p.from_stage} ${p.time_ordered ? "→" : "↔"} ${p.to_stage}: ${p.summary} (${p.anchor_id})`));
      }
      pbox.append(ul);
      body.append(pbox);
    }
    if (!drawer.open) drawer.showModal();
    drawer.scrollTop = 0;
  }

  let activeChainId = null;
  const chainSelect = document.getElementById("chain-select");
  const chainHighlightBtn = document.getElementById("chain-highlight");
  const chainInspectBtn = document.getElementById("chain-inspect");

  function highlightChain(chainId) {
    if (activeChainId === chainId) {
      activeChainId = null;
      for (const c of cards) c.classList.remove("chain-dim", "chain-hit");
      if (chainHighlightBtn) chainHighlightBtn.textContent = "Matrix 강조";
      return;
    }
    const ch = chains.find(c => c.chain_id === chainId);
    if (!ch) return;
    activeChainId = chainId;
    if (chainSelect) chainSelect.value = chainId;
    if (chainHighlightBtn) chainHighlightBtn.textContent = "강조 해제";
    const wanted = new Set(ch.technique_ids || []);
    for (const c of cards) {
      const id = c.dataset.tech;
      const hit = wanted.has(id);
      c.classList.toggle("chain-hit", hit);
      c.classList.toggle("chain-dim", !hit);
      if (hit && c.hidden) {
        const toggles = c.closest(".tactic")?.querySelectorAll(".group-toggle") || [];
        for (const gt of toggles) {
          const parentId = gt.previousElementSibling?.dataset?.tech;
          if (parentId && id.startsWith(parentId + ".") && gt.getAttribute("aria-expanded") !== "true") {
            gt.click();
          }
        }
      }
    }
  }

  if (chainHighlightBtn && chainSelect) {
    chainHighlightBtn.addEventListener("click", () => highlightChain(chainSelect.value));
  }
  if (chainInspectBtn && chainSelect) {
    chainInspectBtn.addEventListener("click", () => openChainModal(chainSelect.value));
  }

  document.addEventListener("click", ev => {
    const target = ev.target.closest("[data-tech]");
    if (!target) return;
    ev.preventDefault();
    openTechnique(target.dataset.tech, 0);
  });

  close.addEventListener("click", () => drawer.close());
  drawer.addEventListener("click", ev => {
    if (ev.target !== drawer) return;
    const rect = drawer.getBoundingClientRect();
    if (ev.clientX < rect.left || ev.clientX > rect.right || ev.clientY < rect.top || ev.clientY > rect.bottom) {
      drawer.close();
    }
  });
})();
