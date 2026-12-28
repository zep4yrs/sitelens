// This reader runs from a saved file. No requests, storage, external fonts or
// HTML evaluation. Every record value is already escaped by html/template.
(function () {
  "use strict";
  document.addEventListener("DOMContentLoaded", function () {
    const byId = id => document.getElementById(id);
    const all = (selector, el = document) => Array.from(el.querySelectorAll(selector));
    const root = document.documentElement;
    const body = document.body;
    const reportID = body.dataset.reportId;
    const name = "SiteLens-" + reportID.slice(0, 12);
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)");
    const scheme = window.matchMedia("(prefers-color-scheme: dark)");
    const find = byId("query");
    const dataNode = byId("review-data");
    // Take the clean document before controls, paging, highlighting or review
    // text are rendered. Saved copies do not accumulate presentation state.
    const initial = "<!doctype html>\n" + root.outerHTML;
    const slot = dataNode.outerHTML;
    const slotStart = initial.indexOf(slot);
    const slotEnd = slotStart + slot.length;
    let timer = 0;
    function notify(text) {
      const banner = byId("notice");
      banner.textContent = text;
      banner.hidden = false;
      clearTimeout(timer);
      timer = setTimeout(() => { banner.hidden = true; }, 3800);
    }
    function el(tag, cls, text) {
      const node = document.createElement(tag);
      if (cls) node.className = cls;
      if (text !== undefined) node.textContent = text;
      return node;
    }
    function scrollToElement(node, position) {
      if (node) node.scrollIntoView({ behavior: reduced.matches ? "instant" : "smooth", block: position || "start", inline: "nearest" });
    }
    root.classList.add("js");
    function theme(dark) {
      root.dataset.theme = dark ? "dark" : "light";
      byId("theme").setAttribute("aria-pressed", String(dark));
      byId("theme").title = dark ? "使用浅色" : "使用深色";
    }
    let manualTheme = false;
    theme(scheme.matches);
    if (scheme.addEventListener) scheme.addEventListener("change", e => { if (!manualTheme) theme(e.matches); });
    byId("theme").onclick = () => { manualTheme = true; theme(root.dataset.theme !== "dark"); };

    const toc = byId("chapters");
    const menu = byId("menu");
    const links = all("#chapters nav a");
    function showToc(open) {
      toc.classList.toggle("open", open);
      menu.setAttribute("aria-expanded", String(open));
    }
    menu.onclick = () => showToc(!toc.classList.contains("open"));
    toc.addEventListener("click", e => { if (e.target.closest("a")) showToc(false); });
    document.addEventListener("pointerdown", e => {
      if (!toc.contains(e.target) && !menu.contains(e.target)) showToc(false);
    });
    let scrollFrame = 0;
    function refreshToc() {
      scrollFrame = 0;
      const h = document.scrollingElement;
      const max = Math.max(0, h.scrollHeight - h.clientHeight);
      byId("read-progress").style.transform = "scaleX(" + (max ? Math.min(1, Math.max(0, h.scrollTop / max)) : 0) + ")";
      let current = links[0];
      for (const a of links) {
        const section = byId(a.hash.slice(1));
        if (!section || !section.getClientRects().length) continue;
        if ((max && h.scrollTop >= max - 2) || section.getBoundingClientRect().top <= Math.min(215,innerHeight*.32)) current = a;
      }
      for (const a of links) {
        if (a === current) a.setAttribute("aria-current","location");
        else a.removeAttribute("aria-current");
      }
    }
    function updateToc() {
      if (!scrollFrame) scrollFrame = requestAnimationFrame(refreshToc);
    }
    window.addEventListener("scroll", updateToc, {passive:true});
    window.addEventListener("resize", updateToc, {passive:true});
    if ("ResizeObserver" in window) new ResizeObserver(updateToc).observe(byId("paper"));

    const findings = all(".finding");
    const groups = all(".finding-group");
    const detailNodes = all("#paper details");
    const levels = all(".level");
    const chartTotal = byId("chart-n")?.textContent || "0";
    const chartCaption = byId("chart-caption")?.textContent || "";
    const decisions = new Map([["pending","待复核"],["need","需补充"],["action","待整改"],["checked","已复核"],["excluded","已排除"]]);
    const filters = all("#dispositions button");
    const entries = new Map();
    let reviewFilter = "all";
    const pageSize = 40;
    let selected = "";
    let printing = false;
    let searching = false;
    const lists = [
      { rows: findings, more: byId("more-findings"), limit: pageSize },
      ...all(".section-block").filter(section => section.querySelector(".table-frame")).map(section => ({
        rows: all("tbody tr", section), more: section.querySelector(".more"), limit: pageSize
      }))
    ];
    function updateLists() {
      const revealAll = searching || printing;
      for (const list of lists) {
        const filter = !revealAll && list.rows === findings ? selected : "";
        let total = 0;
        for (const row of list.rows) {
          const match = (!filter || row.dataset.severity === filter) &&
            (list.rows !== findings || revealAll || reviewFilter === "all" || row.dataset.review === reviewFilter);
          if (match) total++;
          row.hidden = !match || (!revealAll && total > list.limit);
        }
        if (list.more) {
          list.more.hidden = revealAll || total <= list.limit;
          if (!list.more.hidden) list.more.textContent = "再显示 " + Math.min(total-list.limit,pageSize) + " 条 · 剩余 " + (total-list.limit) + " 条";
        }
      }
      for (const group of groups) {
        const shown = all(".finding:not([hidden])", group).length;
        group.hidden = !shown;
        group.querySelector("h3 span").textContent = String(shown);
      }
      const active = levels.find(btn => btn.dataset.level === selected);
      if (byId("review-queue")) {
        byId("review-queue").hidden = revealAll;
        byId("no-review-match").hidden = revealAll || findings.some(row=>!row.hidden);
        for (const b of filters) b.setAttribute("aria-pressed",String(b.dataset.review===reviewFilter));
      }
      if (byId("filter-bar")) {
        byId("filter-bar").hidden = !active || revealAll;
        if (active) byId("filter-label").textContent = active.querySelector("span").textContent + " · " + active.dataset.count + " 项";
      }
      levels.forEach(btn => btn.setAttribute("aria-pressed", String(!revealAll && btn === active)));
      emphasize(revealAll ? "" : selected);
      updateUnfold();
      updateToc();
    }
    lists.forEach(list => {
      if (list.more) list.more.onclick = () => {
        const before = list.rows.filter(r => r.hidden);
        list.limit += pageSize;
        updateLists();
        const first = before.find(r => !r.hidden);
        if (first) {
          const focus = first.querySelector("summary") || first;
          if (focus === first) focus.tabIndex = -1;
          focus.focus({preventScroll:true});
        }
      };
    });
    function emphasize(key) {
      if (!byId("chart-n")) return;
      const level = levels.find(item => item.dataset.level === key);
      byId("chart-n").textContent = level ? level.dataset.count : chartTotal;
      byId("chart-caption").textContent = level ? level.querySelector("span").textContent : chartCaption;
      for (const arc of all("[data-part]")) {
        arc.classList.toggle("focused", arc.dataset.part === key);
        arc.classList.toggle("dimmed", !!key && arc.dataset.part !== key);
      }
    }
    function filter(key) {
      closeSearch();
      selected = selected === key ? "" : key;
      lists[0].limit = pageSize;
      updateLists();
      if (key) scrollToElement(byId("findings"));
    }
    for (const control of levels.concat(all("[data-part]"))) {
      const key = control.dataset.level || control.dataset.part;
      if (control.disabled) continue;
      control.addEventListener("pointerenter", () => emphasize(key));
      control.addEventListener("pointerleave", () => emphasize(searching ? "" : selected));
      control.addEventListener("focus", () => emphasize(key));
      control.addEventListener("blur", () => emphasize(searching ? "" : selected));
      control.addEventListener("click", () => filter(key));
    }
    if (byId("reset-level")) byId("reset-level").onclick = () => filter("");
    for (const btn of filters) btn.onclick = () => {
      closeSearch();
      reviewFilter = btn.dataset.review;
      lists[0].limit = pageSize;
      updateLists();
    };
    if (byId("clear-queue")) byId("clear-queue").onclick = () => {
      selected = ""; reviewFilter = "all"; lists[0].limit = pageSize; updateLists();
      filters[0].focus({preventScroll:true});
    };
    function updateUnfold() {
      if (!byId("unfold")) return;
      const expanded = findings.every(row => row.hidden || row.querySelector("details").open);
      byId("unfold").disabled = !findings.some(row=>!row.hidden);
      byId("unfold").textContent = expanded ? "收起全部" : "展开全部";
      byId("unfold").setAttribute("aria-expanded", String(expanded));
    }
    if (byId("unfold")) {
      byId("unfold").onclick = () => {
        const open = byId("unfold").getAttribute("aria-expanded") !== "true";
        for (const row of findings) if (!row.hidden) row.querySelector("details").open = open;
        updateUnfold();
      };
      let update = 0;
      byId("findings").addEventListener("toggle", () => {
        if (!update) update = requestAnimationFrame(() => { update = 0; updateUnfold(); });
      },true);
    }
    function mode(value) {
      body.dataset.mode = value;
      all("[data-mode-btn]").forEach(b => b.setAttribute("aria-pressed",String(b.dataset.modeBtn === value)));
      updateToc();
    }
    all("[data-mode-btn]").forEach(b => b.addEventListener("click", () => {
      closeSearch();
      mode(b.dataset.modeBtn);
      showToc(false);
    }));

    // Text-node search works with collapsed chapters and untrusted text. Only
    // the active hit is marked, so large tables do not gain thousands of spans.
    let matches = [], cursor = -1, marker = null, searchTimer = 0, previousMode = "";
    const searchBox = byId("search-panel");
    function clearHighlight() {
      if (!marker) return;
      const hit = matches[cursor];
      const originalNode = hit.node;
      const restored = document.createTextNode(hit.raw);
      marker.replaceWith(restored);
      for (const other of matches) if (other.node === originalNode) other.node = restored;
      marker = null;
    }
    function showHit(i) {
      clearHighlight();
      cursor = matches.length ? (i + matches.length) % matches.length : -1;
      byId("search-result").textContent = matches.length ? (cursor+1)+" / "+matches.length : (find.value.trim() ? "无结果" : "");
      byId("next-match").disabled = byId("prev-match").disabled = matches.length < 2;
      if (cursor < 0) return;
      const hit = matches[cursor];
      if (!hit.node.isConnected) return;
      const host = hit.node.parentElement.closest("details");
      if (host) host.open = true;
      marker = el("span","marked-text");
      const word = el("mark","current-match",hit.raw.slice(hit.start,hit.end));
      marker.append(hit.raw.slice(0,hit.start),word,hit.raw.slice(hit.end));
      hit.node.replaceWith(marker);
      scrollToElement(word,"center");
    }
    function searchNow() {
      clearTimeout(searchTimer);
      searchTimer = 0;
      clearHighlight();
      matches = [];
      const query = find.value.trim();
      if (query && !searching) {
        previousMode = body.dataset.mode;
        searching = true;
        mode("full");
        updateLists();
      } else if (!query && searching) {
        searching = false;
        mode(previousMode || "full");
        updateLists();
      }
      if (query) {
        const re = new RegExp(query.replace(/[.*+?^$\x7b\x7d()\x7c[\]\\]/g, "\\$&"), "gi");
        const walker = document.createTreeWalker(byId("paper"), NodeFilter.SHOW_TEXT);
        let node;
        while ((node = walker.nextNode())) {
          if (!node.data.trim() || node.parentElement.closest("button,[hidden],svg,.brief-note,.row-notes,.review-reference,.section-head .count,.review-tools,.notes-indicator,#review-queue")) continue;
          const raw = node.data;
          re.lastIndex = 0;
          let match;
          while ((match = re.exec(raw))) matches.push({node,raw,start:match.index,end:re.lastIndex});
        }
      }
      showHit(0);
    }
    function openSearch() {
      showToc(false);
      root.classList.add("searching");
      searchBox.hidden = false;
      byId("search-toggle").setAttribute("aria-expanded","true");
      find.focus();
      find.select();
    }
    function closeSearch() {
      if (searchBox.hidden) return;
      const giveFocus = searchBox.contains(document.activeElement);
      root.classList.remove("searching");
      searchBox.hidden = true;
      byId("search-toggle").setAttribute("aria-expanded","false");
      find.value = "";
      searchNow();
      if (giveFocus) byId("search-toggle").focus({preventScroll:true});
    }
    byId("search-toggle").onclick = () => searchBox.hidden ? openSearch() : closeSearch();
    byId("search-close").onclick = closeSearch;
    byId("next-match").onclick = () => showHit(cursor+1);
    byId("prev-match").onclick = () => showHit(cursor-1);
    find.addEventListener("input",() => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(searchNow,110);
    });
    document.addEventListener("keydown",e => {
      if (document.querySelector("dialog[open]") || e.isComposing) return;
      if (e.key === "Escape") {
        if (!searchBox.hidden) { e.preventDefault(); closeSearch(); }
        if (toc.classList.contains("open")) { showToc(false); menu.focus(); }
      }
      if (((e.ctrlKey || e.metaKey) && e.key.toLowerCase()==="k") ||
          (e.key==="/" && !e.ctrlKey && !e.metaKey && !e.altKey && !e.target.closest("input,textarea"))) {
        e.preventDefault(); openSearch();
      }
      if (e.key==="Enter" && e.target===find) {
        e.preventDefault();
        if (searchTimer) { searchNow(); return; }
        showHit(cursor + (e.shiftKey ? -1 : 1));
      }
    });

    // Notes are portable, scoped to this exact document, and never stored in
    // localStorage (file:// storage can be unavailable or shared unexpectedly).
    const anchors = new Map([["overview","报告摘要"]]);
    findings.forEach(row => anchors.set(row.id,row.querySelector(".item-title").textContent));
    const editor = byId("editor"), reviewList = byId("review-list");
    const noteText = byId("note-text"), before = byId("note-before"), after = byId("note-after");
    const confirmRemove = byId("confirm-remove");
    const limit = 500;
    const noteFormat = "SiteLens.review.v1";
    let notes = [], editingID = "", activeAnchor = "overview", removeID = "", dirty = false;
    let selectedID = "";
    function checkNotes(entries) {
      if (!Array.isArray(entries) || entries.length > limit) throw new Error("批注数量或格式不正确。");
      const seen = new Set();
      return entries.map(entry => {
        if (!entry || typeof entry.id !== "string" || !/^[a-f0-9]{24}$/.test(entry.id) ||
            seen.has(entry.id) || !anchors.has(entry.anchor) || typeof entry.time !== "string" ||
            !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(entry.time) || !Number.isFinite(Date.parse(entry.time))) {
          throw new Error("批注标识、时间或对应章节无效。");
        }
        const value = (key,max) => {
          if (typeof entry[key] !== "string" || entry[key].length > max) throw new Error("批注文字无效或超出长度限制。");
          return entry[key].trim();
        };
        const item = {id:entry.id,anchor:entry.anchor,time:entry.time,text:value("text",3000),before:value("before",1200),after:value("after",1200)};
        if (entry.decision !== undefined && entry.decision !== "") {
          if (!decisions.has(entry.decision) || item.anchor==="overview") throw new Error("复核状态无效。");
          item.decision = entry.decision;
        }
        for (const [key,max] of [["owner",48],["basis",160]]) {
          if (entry[key] !== undefined) {
            const text = value(key,max);
            if (text && item.anchor !== "overview") item[key]=text;
          }
        }
        if (item.decision && !item.text) throw new Error("更改复核状态时，请写明判断依据。");
        if ((!item.text && !item.before) || !!item.before !== !!item.after) throw new Error("请提供批注正文或完整的整改前后记录。");
        seen.add(item.id);
        return item;
      });
    }
    function newID() {
      const bytes = crypto.getRandomValues(new Uint8Array(12));
      return Array.from(bytes,n=>n.toString(16).padStart(2,"0")).join("");
    }
    function flag(value) {
      dirty = value;
      const state = byId("saved-state");
      state.classList.toggle("dirty",dirty);
      state.textContent = dirty ? "批注已更改，请保存报告或导出批注。" :
        (notes.length ? "已载入 " + notes.length + " 条批注。" : "在本机编辑，保存报告可带走批注。");
    }
    function openEditor(anchor,old) {
      closeSearch();
      activeAnchor = anchor;
      editingID = old ? old.id : "";
      byId("editor-title").textContent = old ? "编辑批注" : anchor==="overview" ? "写批注" : "记录复核意见";
      byId("note-anchor").textContent = anchors.get(anchor);
      byId("review-options").hidden = anchor==="overview";
      for (const input of all('input[name="decision"]')) input.checked = input.value===(old?.decision || "");
      byId("review-owner").value = old?.owner || "";
      byId("review-basis").value = old?.basis || "";
      noteText.value = old?.text || "";
      before.value = old?.before || "";
      after.value = old?.after || "";
      byId("comparison").open = !!before.value;
      byId("editor-error").textContent = "";
      editor.showModal();
      noteText.focus();
    }
    function selectReview(id,scroll) {
      const index = notes.findIndex(item => item.id === id);
      if (index<0) return;
      selectedID = id;
      const pos = index+1;
      const scrub = byId("scrub");
      scrub.value = String(pos);
      byId("scrub-position").textContent = pos + " / " + notes.length;
      scrub.setAttribute("aria-valuetext", "第 " + pos + " 条 · " + anchors.get(notes[index].anchor));
      all(".review",reviewList).forEach((node,i) => node.classList.toggle("selected",i===index));
      if (scroll) scrollToElement(byId("note-"+id),"center");
    }
    function comparisonColumn(label, content) {
      const col = el("div");
      col.append(el("b","",label),el("p","comparison-text",content));
      return col;
    }
    function renderNotes() {
      closeSearch();
      reviewList.replaceChildren();
      notes.sort((a,b) => a.time.localeCompare(b.time) || a.id.localeCompare(b.id));
      const groups = new Map();
      for (const note of notes) {
        if (!groups.has(note.anchor)) groups.set(note.anchor,[]);
        groups.get(note.anchor).push(note);
        const article = el("article","review");
        article.id = "note-" + note.id;
        const head = el("div","review-head");
        const anchor = el("a","",anchors.get(note.anchor));
        anchor.href = "#" + note.anchor;
        anchor.onclick = e => {
          e.preventDefault();
          closeSearch();
          const row = byId(note.anchor);
          if (note.anchor !== "overview") {
            selected = ""; reviewFilter = "all";
            lists[0].limit = Math.max(lists[0].limit,findings.indexOf(row)+1);
            updateLists();
            row.querySelector("details").open = true;
          }
          scrollToElement(row);
        };
        const date = el("time","",new Date(note.time).toLocaleString("zh-CN",{hour12:false}));
        date.dateTime = note.time;
        const edit = el("button","link push","编辑");
        edit.onclick = () => openEditor(note.anchor,note);
        const remove = el("button","link remove","删除");
        remove.onclick = () => { removeID=note.id;confirmRemove.showModal(); };
        head.append(anchor,date,edit,remove);
        article.append(head);
        if (note.owner || note.basis || note.decision) {
          const meta = el("p","review-facts");
          if (note.decision) meta.append(el("span","review-status",decisions.get(note.decision)));
          if (note.owner) meta.append(el("span","","复核人 "+note.owner));
          if (note.basis) meta.append(el("span","","依据 "+note.basis));
          article.append(meta);
        }
        if (note.text) article.append(el("p","note-content",note.text));
        if (note.before) {
          const pair = el("div","compare");
          pair.append(comparisonColumn("整改前",note.before),comparisonColumn("整改后",note.after));
          article.append(pair);
        }
        reviewList.append(article);
      }
      const counts = {all:findings.length,pending:0,need:0,action:0,checked:0,excluded:0};
      for (const row of findings) {
        const items = groups.get(row.id) || [];
        const decisionNote = items.reduce((last,item)=>item.decision ? item : last,null);
        const decision = decisionNote?.decision || "pending";
        entries.set(row.id,decisionNote);
        row.dataset.review = decision;
        counts[decision]++;
        const status=row.querySelector(".decision-text");
        status.textContent = decisionNote ? [decisions.get(decision),decisionNote.owner].filter(Boolean).join(" · ") : "待复核";
        let ref = row.querySelector(".review-reference");
        if (!ref) {
          ref=el("a","review-reference");
          row.querySelector(".review-chain").after(ref);
        }
        ref.hidden=!decisionNote;
        if (decisionNote) {
          ref.href="#note-"+decisionNote.id;
          ref.onclick=()=>selectReview(decisionNote.id,false);
          ref.textContent=[new Date(decisionNote.time).toLocaleDateString("zh-CN"),
            decisionNote.basis ? "依据 "+decisionNote.basis : "",decisionNote.text].filter(Boolean).join(" · ");
        } else {
          ref.removeAttribute("href");
          ref.onclick=null;
          ref.textContent="";
        }
        const label = row.querySelector(".review-status");
        label.hidden = decision==="pending";
        label.textContent = decisions.get(decision);
        const indicator = row.querySelector(".notes-indicator");
        indicator.hidden = !items.length;
        indicator.textContent = items.length ? items.length + " 条批注" : "";
        const box = row.querySelector(".row-notes");
        box.replaceChildren();
        for (const item of items) {
          if (item===decisionNote) continue;
          const note = el("a","",item.text || "查看整改前后");
          note.href = "#note-" + item.id;
          note.onclick = () => selectReview(item.id,false);
          box.append(note);
        }
      }
      byId("note-count").textContent = notes.length + " 条";
      if (byId("review-progress")) {
        const done=counts.checked+counts.excluded;
        byId("review-progress").value=done;
        byId("review-rate").textContent=done+" / "+findings.length;
        for (const b of filters) b.querySelector("span").textContent=String(counts[b.dataset.review]);
      }
      updateLists();
      byId("nav-count").textContent = String(notes.length);
      byId("save-notes").disabled = !notes.length;
      byId("review-scrub").hidden = notes.length < 2;
      byId("scrub").max = String(Math.max(notes.length,1));
      if (notes.length) selectReview(notes.some(x=>x.id===selectedID) ? selectedID : notes[notes.length-1].id,false);
      updateToc();
    }
    byId("scrub").oninput = e => {
      const note = notes[Number(e.target.value)-1];
      if (note) selectReview(note.id,false);
    };
    byId("scrub").onchange = () => selectReview(selectedID,true);
    all(".add-note").forEach(b => { b.onclick = () => openEditor(b.dataset.for); });
    byId("cancel-note").onclick = byId("close-note").onclick = () => editor.close();
    byId("commit-note").onclick = () => {
      if (editingID === "" && notes.length >= limit) {
        byId("editor-error").textContent = "当前报告最多支持 500 条批注。";
        return;
      }
      if (!!before.value.trim() !== !!after.value.trim()) {
        byId("comparison").open = true;
        byId("editor-error").textContent = "请同时填写整改前和整改后，或同时留空。";
        (before.value.trim() ? after : before).focus();
        return;
      }
      const item = {id:editingID || newID(),anchor:activeAnchor,time:new Date().toISOString(),text:noteText.value,before:before.value,after:after.value};
      if (activeAnchor!=="overview") {
        item.decision=document.querySelector('input[name="decision"]:checked')?.value || "";
        item.owner=byId("review-owner").value;
        item.basis=byId("review-basis").value;
      }
      try { notes = checkNotes(notes.filter(x => x.id !== editingID).concat(item)); }
      catch (e) {byId("editor-error").textContent = e.message; return;}
      selectedID = item.id;
      editor.close();
      renderNotes();
      flag(true);
      notify("已记下批注。关闭前请保存报告。");
    };
    byId("keep-note").onclick = () => confirmRemove.close();
    byId("delete-note").onclick = () => {
      notes = notes.filter(item => item.id !== removeID);
      confirmRemove.close(); renderNotes(); flag(true);
    };
    function download(content, type, filename) {
      const blob = new Blob([content],{type:type+";charset=utf-8"});
      const url = URL.createObjectURL(blob);
      const a = el("a");
      a.href = url; a.download = filename; a.hidden = true;
      body.append(a);
      try { a.click(); } finally {
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url),30000);
      }
    }
    function safeJSON(value) {
      return JSON.stringify(value).replace(/[<>&\u2028\u2029]/g, c => "\\u"+c.charCodeAt(0).toString(16).padStart(4,"0"));
    }
    // A ledger is a human-readable handoff, not a replacement for the JSON
    // roundtrip. Treat all imported comments and file names as untrusted.
    function csvCell(value) {
      let text=String(value ?? "");
      if (/^[\s\u0000-\u001f\ufeff]*[=+\-@＝＋－＠]/u.test(text) || /^[\t\r\n]/.test(text)) text="'"+text;
      return '"'+text.replace(/"/g,'""')+'"';
    }
    if (byId("review-ledger")) byId("review-ledger").onclick = () => {
      closeSearch();
      const header=["记录编号","标题","级别","来源或规则","依据摘要","人工结论","复核人","复核依据","复核时间（UTC）","复核意见","整改前","整改后"];
      const rows=[header];
      for (const row of findings) {
        const last=entries.get(row.id);
        const text=selector=>row.querySelector(selector)?.textContent || "";
        rows.push([text(".record-key"),anchors.get(row.id),text(".badge"),text(".origin"),text(".review-location") || text(".basis-label"),
          decisions.get(last?.decision || "pending"),last?.owner,last?.basis,last?.time,last?.text,last?.before,last?.after]);
      }
      const csv="\ufeff"+rows.map(row=>row.map(csvCell).join(",")).join("\r\n")+"\r\n";
      try {
        download(csv,"text/csv",name+"-复核台账.csv");
        notify("已请求导出全部 "+findings.length+" 项最近结论。保留完整批注请另存报告。");
      } catch (_) {notify("台账下载失败，请检查浏览器的下载权限。");}
    };
    byId("save").onclick = () => {
      if (slotStart < 0) {notify("无法生成副本，请先导出批注。");return;}
      try {
        // Rebuild only the inert JSON data slot. In particular, note text cannot
        // terminate the script element or change the reader's CSP hash.
        const data = dataNode.cloneNode(false);
        data.textContent = safeJSON(notes);
        const copy = initial.slice(0,slotStart) + data.outerHTML + initial.slice(slotEnd);
        download(copy,"text/html",name+(notes.length ? "-批注版" : "")+".html");
        flag(false);
        byId("saved-state").textContent = "已请求下载报告，请确认文件已保存。";
        notify(notes.length ? "报告副本包含 " + notes.length + " 条批注。" : "已请求下载单文件报告。");
      } catch (_) { notify("下载失败，请检查浏览器的下载权限。"); }
    };
    byId("save-notes").onclick = () => {
      try {
        const file = {format:noteFormat,report:reportID,notes};
        download(JSON.stringify(file,null,2),"application/json",name+"-批注.json");
        flag(false);
        byId("saved-state").textContent = "已请求下载批注，请确认文件已保存。";
        notify("批注可导入同一份报告。");
      } catch (_) { notify("批注导出失败，请检查浏览器的下载权限。"); }
    };
    byId("load-notes").onclick = () => byId("note-file").click();
    byId("note-file").onchange = async e => {
      const file = e.target.files[0]; e.target.value = "";
      if (!file) return;
      if (file.size > 20*1024*1024) { notify("批注文件超过 20 MB，未导入。"); return; }
      let input;
      try { input = JSON.parse(await file.text()); }
      catch (_) { notify("无法读取，请使用导出的批注 JSON 文件。"); return; }
      if (!input || input.format !== noteFormat || input.report !== reportID) {
        notify("批注与这份报告不匹配，未导入。"); return;
      }
      try {
        const entries = checkNotes(input.notes);
        const accepted = [];
        let conflicts = 0;
        for (const item of entries) {
          const current = notes.find(n => n.id===item.id);
          if (!current) accepted.push(item);
          else if (JSON.stringify(current)!==JSON.stringify(item)) conflicts++;
        }
        if (notes.length+accepted.length>limit) {notify("合并后超过 500 条批注，未导入。");return;}
        if (accepted.length) {
          notes.push(...accepted);
          renderNotes();
          flag(true);
        }
        notify("新增 " + accepted.length + " 条，重复 " + (entries.length-accepted.length-conflicts) +
          " 条。" + (conflicts ? conflicts+" 条内容有冲突，保留了本地版本。" : ""));
      } catch (err) { notify(err.message); }
    };
    try { notes = checkNotes(JSON.parse(dataNode.textContent)); }
    catch (_) { notify("内嵌批注无法读取，报告正文仍可使用。"); }
    window.addEventListener("beforeunload", e => {
      if (dirty) { e.preventDefault();e.returnValue = ""; }
    });
    let openBeforePrint = new Set();
    window.addEventListener("beforeprint", () => {
      if (printing) return;
      openBeforePrint = new Set(detailNodes.filter(d => d.open));
      printing = true;
      updateLists();
      detailNodes.forEach(d => { d.open = true; });
    });
    window.addEventListener("afterprint", () => {
      if (!printing) return;
      printing = false;
      detailNodes.forEach(d => { d.open = openBeforePrint.has(d); });
      updateLists();
    });
    byId("print").onclick = () => { closeSearch();window.print(); };
    updateLists();
    renderNotes();
    flag(false);
    updateToc();
  }, {once:true});
})();
