/* Presentational only. The desktop shell and the web application share this file.
   Turbo retains the head and replaces the body. Never keep a scene for an old body. */
(function () {
  "use strict";
  if (window.__slStudio) return;
  window.__slStudio = true;
  const $ = (selector, parent = document) => parent.querySelector(selector);
  const all = (selector, parent = document) => Array.from(parent.querySelectorAll(selector));
  const system = window.matchMedia("(prefers-reduced-motion: reduce)");
  const quiet = () => system.matches || document.documentElement.hasAttribute("data-reduce-motion");
  const symbol = '<span class="sl-symbol" aria-hidden="true"></span>';
  const glyph = path => '<svg class="sl-glyph" viewBox="0 0 24 24" aria-hidden="true"><path d="' + path + '"/></svg>';
  const sectionIcons = {
    look:"M5 4h14a2 2 0 0 1 2 2v10H3V6a2 2 0 0 1 2-2ZM12 16v4m-5 0h10",
    data:"M4 6c0-4 16-4 16 0S4 10 4 6v12c0 4 16 4 16 0V6M4 12c0 4 16 4 16 0",
    engine:"M3 7h9m4 0h5M3 17h3m4 0h11M12 5h4v4h-4zM6 15h4v4H6z",
    desktop:"M3 4h18v13H3ZM1 20h22",
    about:"M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0ZM12 11v5m0-9v.5",
    legal:"M5 3h10l4 4v14H5Zm9 0v5h5M8 12h8M8 16h6"
  };
  const tabIcons = {
    history:"M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0ZM12 7v5l4 2.5",
    feedback:"M5 4h14a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H9l-5 3V6a2 2 0 0 1 1-2ZM8 9h9M8 13h5",
    intel:sectionIcons.data,
    chain:"M8 6a2.5 2.5 0 1 1-5 0 2.5 2.5 0 0 1 5 0Zm0 12a2.5 2.5 0 1 1-5 0 2.5 2.5 0 0 1 5 0Zm13-6a2.5 2.5 0 1 1-5 0 2.5 2.5 0 0 1 5 0ZM8 7l8 4m0 2-8 4"
  };
  /* 非中文界面（5.3.5 起含日/韩/德/法/西/俄）：本文件的壳级 aria-label 只备了中英两版，
     外语一律退回英文，别再按「只有 en-US 才算外语」漏掉新语言。 */
  function foreignUI() {
    const lang = (document.documentElement.lang || "zh-CN").toLowerCase();
    return !/^zh/.test(lang);
  }
  function decorateShell() {
    const body = document.body;
    if (!body || !body.dataset.slPage) return;
    const side = $(".tw-left");
    if (side && !$("#wb-hero") && !$(".sl-sig",side)) {
      const home = document.createElement("a");
      home.href = "/app";
      home.className = "sl-sig";
      home.setAttribute("aria-label",foreignUI() ? "SiteLens home" : "返回 SiteLens 工作台");
      home.innerHTML = '<span class="sl-sig-icon">' + symbol + '</span><span class="sl-sig-word">SiteLens</span>' + glyph("M4 12h16m-5-5 5 5-5 5");
      side.append(home);
    }
    all(".top-nav a[data-key]").forEach(link => {
      const key = link.dataset.key, img = $("svg",link);
      if (!tabIcons[key] || !img || img.classList.contains("sl-glyph")) return;
      img.outerHTML = glyph(tabIcons[key]);
    });
    all(".settings-nav .sn-item").forEach(btn => {
      if (!$(".sl-glyph",btn) && sectionIcons[btn.dataset.key])
        btn.insertAdjacentHTML("afterbegin",glyph(sectionIcons[btn.dataset.key]));
    });
    all(".sl-mini-stack").forEach(el => {
      if (!el.firstElementChild) el.innerHTML = symbol;
    });
  }

  const clamp = (n, lo = 0, hi = 1) => Math.max(lo,Math.min(hi,n));
  function ease(a,b,n) {
    const p = clamp((n-a)/(b-a));
    return p*p*(3-2*p);
  }
  function makeSheet(name) {
    const el = document.createElement("span");
    el.className = "sl-glass " + name;
    el.innerHTML = '<span class="backplate"></span>' +
      [-1.45,-.65,0,.65,1.45].map(z => '<span class="edge" style="transform:translateZ(' + z + 'px)"></span>').join("") +
      '<span class="face"><span class="crystal"></span><span class="sl-traffic"><i></i><i></i><i></i></span>' +
      '<span class="rule"></span><span class="sl-page-lines"><i></i><i></i><i></i></span><span class="shine"></span></span>' +
      '<span class="rail"></span>';
    return {el, shine:$(".shine",el), rail:$(".rail",el), lines:all(".sl-page-lines i",el)};
  }

  function artwork(hero, signal) {
    const button = $(".sl-art",hero);
    if (!button) return;
    const wrapper = $(".wb-hero-recent",hero);
    const surface = hero.closest(".tw-canvas");
    const pane = hero.closest(".tw-canvaspane");
    button.innerHTML = '<span class="sl-figure" aria-hidden="true"><span class="sl-ground"><i></i><i></i><i></i></span>' +
      '<span class="sl-world"><span class="sl-rig"></span></span></span>' + symbol;
    const rig = $(".sl-rig",button);
    const sheets = ["rear","middle","front"].map(makeSheet);
    const shadows = all(".sl-ground i",button);
    sheets.forEach(p => rig.append(p.el));
    const on = (node,name,fn,opts = {}) => node.addEventListener(name,fn,{...opts,signal});
    const springs = new Map();
    let frame = 0, timer = 0, last = 0, clock = 0, idle = 0, moved = false;
    let inside = false, pressed = null, open = false, hover = false, detail = false;
    let x = 0, y = 0, startX = 0, startY = 0, hx = 0, hy = 0;
    let compact = false, visible = true, changed = false, busy = false;
    const layoutAnimations = new Set();
    const watch = new IntersectionObserver(entries => {
      visible = entries[0].isIntersecting;
      resync();
    });
    watch.observe(button);
    function active() {
      return !signal.aborted && button.isConnected && !document.hidden && visible && !hero.hidden &&
        !compact && (!pane || pane.classList.contains("active"));
    }
    function stop() {
      cancelAnimationFrame(frame); clearTimeout(timer);
      frame = timer = last = 0;
    }
    function queue() {
      if (!active() || frame) return;
      frame = requestAnimationFrame(paint);
    }
    function input() {
      clearTimeout(timer);timer = 0;idle = 0;
      queue();
    }
    function spring(key, dest, dt, damping = .82, frequency = 15) {
      let p = springs.get(key);
      if (!p) {p = {x:0,v:0};springs.set(key,p)}
      if (quiet()) {p.x = dest;p.v = 0;return dest}
      let left = dt;
      while (left > 0) {
        const step = Math.min(1/150,left);
        p.v += ((dest-p.x)*frequency*frequency - 2*damping*frequency*p.v)*step;
        p.x += p.v*step;
        left -= step;
      }
      if (Math.abs(p.v) < .002 && Math.abs(dest-p.x) < .0003) {p.x = dest;p.v = 0}
      else busy = true;
      return p.x;
    }
    function paint(now) {
      frame = 0;
      if (!active()) return;
      const dt = last ? clamp((now-last)/1000,.001,.041) : .016;
      last = now;
      clock += dt;
      busy = false;
      const calm = quiet();
      const elapsed = calm ? 2 : clock;
      const f = spring("spread", open ? 1 : 0, dt,.72);
      const h = spring("hover", !calm && hover ? 1 : 0,dt);
      const down = spring("grip", !calm && pressed !== null ? 1 : 0,dt);
      const dragging = pressed !== null;
      const rx = spring("rx", calm ? 0 : x + hx, dt, dragging ? .94 : .78, dragging ? 33 : 14);
      const ry = spring("ry", calm ? 0 : y + hy, dt, dragging ? .94 : .8, dragging ? 33 : 14);
      if (idle) idle += dt;
      const beat = !calm && idle && idle < 3.1 ? Math.sin(Math.PI*idle/3.1)**2 : 0;
      const fold = 1-ease(0,.86,elapsed);
      const fan = .37*h + .72*f + .43*down + .54*beat;
      const turn = 32+rx+4.4*f+5*beat*Math.sin(idle*2.5)-fold*14;
      rig.style.transform = "translateY(" + (-4*h-5*beat+fold*9) + "px) rotateX(" +
        (-19+ry-2*down+fold*9) + "deg) rotateY(" + turn + "deg) rotateZ(" + (-3.1-rx*.08) + "deg)";
      sheets.forEach((s,i) => {
        const n = i-1;
        const arrived = ease(i*.09,.79+i*.11,elapsed);
        const wave = beat*Math.sin(idle*2.4-i*.79);
        const dx = n*(4+fan*16) + (1-arrived)*(n*13-10);
        const dy = n*(-.5+fan*1.2) + 5.4*wave + 14*(1-arrived);
        const dz = n*(48+fan*34) + (1-arrived)*n*45 + 7*wave;
        s.el.style.opacity = ease(0,.3,arrived);
        s.el.style.transform = "translate3d("+dx+"px,"+dy+"px,"+dz+"px) rotateZ("+
          (n*fan*4+wave*2)+"deg) rotateY("+(n*fan*5.5)+"deg)";
        s.el.style.setProperty("--spec",clamp(.42+rx*.015+ry*.003+i*.04)*100+"%");
        s.shine.style.transform = "translateX("+(-98+99*clamp((elapsed-.16-i*.07)/.82)+rx*1.35+beat*36+i*3+f*19)+"%)";
        s.rail.style.transform = "translate3d(0,"+(8*h+5*wave)+"px,2.5px)";
        shadows[i].style.opacity = (.96-.22*h-.13*down-.35*f)*arrived;
        shadows[i].style.transform = "translate3d("+(n*(26+fan*19)+rx*n*.5)+"px,"+
          (69+n*7+1.4*ry)+"px,0) rotate(-13deg) scale("+(1+i*.02+fan*.045)+")";
        s.lines.forEach((line,m) => {
          const length = ease(.22+i*.067+m*.045,.73+i*.067+m*.045,elapsed);
          line.style.transform = "scaleX("+length*(1+wave*.03)+")";
        });
      });
      if (!calm && (busy || elapsed < 1.1 || (idle && idle < 3.1))) queue();
      else {
        last = 0;
        if (!calm && !open && !hover && pressed === null && !hx && !hy && !timer) {
          timer = setTimeout(() => {timer = 0; idle = .001;queue()},idle ? 6400 : 2850);
        }
      }
    }
    function syncLabel() {
      const english = foreignUI();
      button.classList.toggle("detail",open);
      button.setAttribute("aria-pressed",String(open || detail));
      const action = compact ? (english ? "Expand the SiteLens mark" : "展开 SiteLens 标志")
        : detail ? (english ? "Return to the compact mark" : "收起 SiteLens 标志")
        : open ? (english ? "Fold the pages" : "收起网页叠层")
        : (english ? "Spread the pages. Drag or use the arrow keys to rotate." : "展开网页叠层，可按方向键或拖动旋转");
      button.setAttribute("aria-label",action);
      button.title = action;
    }
    // One real record list moves with the wordmark. Measure only on a deliberate
    // expand/collapse, never on the per-frame pointer or idle animation path.
    function setCompact(next, animate) {
      const parts = animate && !quiet() && button.animate ?
        all(".sl-art,.sl-wordmark,.empty-title,.empty-desc,.wb-hero-actions,.wb-hero-recent",hero) : [];
      const before = parts.map(el => el.getBoundingClientRect());
      cancelLayout();
      compact = next;
      hero.classList.toggle("sl-compact",next);
      syncLabel();
      if (!parts.length) return;
      const after = parts.map(el => el.getBoundingClientRect());
      parts.forEach((el,i) => {
        const a = before[i], b = after[i];
        if (!a.width || !b.width || !a.height || !b.height) return;
        const scale = el === button || el.classList.contains("sl-wordmark") ? a.width / b.width : 1;
        const dx = a.left + a.width/2 - b.left - b.width/2;
        const dy = a.top + a.height/2 - b.top - b.height/2;
        const anim = el.animate([
          {transform:"translate("+dx+"px,"+dy+"px) scale("+scale+")"},
          {transform:"translate(0,0) scale(1)"}
        ],{duration:el === button ? 430 : 385,easing:"cubic-bezier(.21,.77,.2,1)"});
        layoutAnimations.add(anim);
        anim.onfinish = () => layoutAnimations.delete(anim);
      });
    }
    function cancelLayout() {
      layoutAnimations.forEach(animation => animation.cancel());
      layoutAnimations.clear();
    }
    function resync(animate = false) {
      if (signal.aborted) return;
      if (quiet() || document.hidden) cancelLayout();
      if (!wrapper || wrapper.hidden) detail = false;
      const small = !!wrapper && !wrapper.hidden && !detail;
      if (small !== compact || !changed) {
        setCompact(small,animate === true && changed);
        changed = true;
      }
      if (!active()) stop();
      else input();
    }
    function resetPointer() {
      x = y = 0;
      hover = inside = false;
      pressed = null;
      input();
    }
    const observer = new MutationObserver(resync);
    observer.observe(hero,{attributes:true,attributeFilter:["hidden"]});
    if (wrapper) observer.observe(wrapper,{attributes:true,attributeFilter:["hidden"]});
    if (pane) observer.observe(pane,{attributes:true,attributeFilter:["class"]});
    on(document,"visibilitychange",resync);
    on(document,"sl:appearance",resync);
    on(document,"sl:i18n-ready",syncLabel);
    on(system,"change",resync);
    on(button,"pointerenter",e => {
      if (e.pointerType !== "touch") {hover = inside = true;input()}
    });
    on(button,"pointerleave",() => {
      inside = hover = false;
      if (pressed === null) {x = y = 0;input()}
    });
    on(surface,"pointermove",e => {
      if (!active() || quiet() || e.pointerType === "touch" || pressed !== null) return;
      const r = button.getBoundingClientRect();
      x = clamp((e.clientX-r.left-r.width/2)/(inside?r.width*.5:410),-1,1)*(inside?11:4.5);
      y = -clamp((e.clientY-r.top-r.height/2)/(inside?r.height*.5:335),-1,1)*(inside?7:3.4);
      input();
    },{passive:true});
    on(surface,"pointerleave",() => {if (pressed===null) resetPointer()});
    on(button,"pointerdown",e=>{
      if (e.button !== 0 || pressed !== null || !e.isPrimary) return;
      moved = false;
      if (compact || quiet()) return;
      pressed = e.pointerId;startX = e.clientX;startY = e.clientY;hx = hy = 0;
      button.setPointerCapture(e.pointerId);
      input();
    });
    on(button,"pointermove",e => {
      if (pressed !== e.pointerId) return;
      const dx = e.clientX-startX, dy = e.clientY-startY;
      if (Math.hypot(dx,dy) > 4) moved = true;
      if (moved) {x = Math.tanh(dx/139)*42;y = -Math.tanh(dy/135)*24;input()}
    });
    const release = e => {
      if (e.pointerId !== pressed) return;
      pressed = null;
      if (button.hasPointerCapture(e.pointerId)) button.releasePointerCapture(e.pointerId);
      x = y = 0;
      hover = e.pointerType !== "touch" && button.matches(":hover");
      input();
    };
    for (const eventName of ["pointerup","pointercancel","lostpointercapture"]) on(button,eventName,release);
    on(button,"click",e=>{
      if (moved && e.detail) {moved=false;return}
      if (wrapper && !wrapper.hidden) {
        detail = !detail;
        open = false;clock = detail ? .35 : 2;
        const canvas = hero.closest(".tw-canvas");
        if (detail && canvas) canvas.scrollTop = 0;
        resync(true);
      } else open = !open;
      syncLabel();input();
    });
    on(button,"keydown",e => {
      if (e.key==="Escape") {
        hx=hy=0;detail=open=false;resync(true);syncLabel();return;
      }
      if (compact || !e.key.startsWith("Arrow") || quiet()) return;
      e.preventDefault();
      if (e.key==="ArrowLeft") hx=clamp(hx-10,-36,36);
      if (e.key==="ArrowRight") hx=clamp(hx+10,-36,36);
      if (e.key==="ArrowUp") hy=clamp(hy+7,-22,22);
      if (e.key==="ArrowDown") hy=clamp(hy-7,-22,22);
      input();
    });
    on(button,"blur",() => {hx=hy=0;input()});
    signal.addEventListener("abort",()=>{stop();cancelLayout();watch.disconnect();observer.disconnect()},{once:true});
    resync();
  }

  // Preserve the existing row controls and their ordering. On WebViews without
  // native popovers the same controls stay inline and wrap normally.
  function rowMenus(table, signal) {
    if (!("showPopover" in HTMLElement.prototype)) return;
    const body = table.tBodies[0];
    if (!body) return;
    let serial = 0;
    const headings = all("thead th",table).map(th => th.textContent);
    function prepare() {
      all(".sl-row-actions:not(.sl-prepared)",body).forEach(cell => {
        const row = cell.parentElement;
        Array.from(row.cells).forEach((item,i) => { item.dataset.label = headings[i] || ""; });
        cell.classList.add("sl-prepared");
        const panel = document.createElement("div");
        panel.className = "sl-row-menu";
        panel.id = "sl-row-menu-" + (++serial);
        panel.setAttribute("popover","auto");
        panel.setAttribute("role","group");
        panel.setAttribute("aria-label","记录操作");
        const trigger = document.createElement("button");
        trigger.type = "button";
        trigger.className = "sl-row-more";
        trigger.setAttribute("popovertarget",panel.id);
        trigger.setAttribute("aria-label","更多操作 · " + row.cells[2].textContent);
        trigger.title = "更多操作";
        trigger.innerHTML = glyph("M5 12h.01M12 12h.01M19 12h.01");
        while (cell.firstChild) panel.appendChild(cell.firstChild);
        cell.append(trigger,panel);
      });
    }
    prepare();
    const changes = new MutationObserver(prepare);
    changes.observe(body,{childList:true});
    let opened = null;
    function position() {
      if (!opened || !opened.isConnected) return;
      const box = opened.previousElementSibling.getBoundingClientRect();
      const size = opened.getBoundingClientRect();
      const left = Math.max(8,Math.min(innerWidth-size.width-8,box.right-size.width));
      const below = box.bottom + 5;
      const above = box.top - 5 - size.height;
      opened.style.left = left + "px";
      opened.style.top = Math.max(8,below + size.height < innerHeight-8 ? below :
        (above >= 8 ? above : innerHeight-size.height-8)) + "px";
    }
    function hide() {
      if (opened && opened.isConnected && opened.matches(":popover-open")) opened.hidePopover();
      opened = null;
    }
    body.addEventListener("beforetoggle",e => {
      if (!e.target.classList.contains("sl-row-menu")) return;
      if (e.newState === "open") {
        const menu = opened = e.target;
        menu.style.visibility = "hidden";
        requestAnimationFrame(() => {
          if (opened !== menu || signal.aborted) return;
          position();
          menu.style.removeProperty("visibility");
        });
      } else if (opened === e.target) opened = null;
    },{capture:true,signal});
    body.addEventListener("click",e => {
      if (e.target.closest(".sl-row-menu button")) hide();
    },{signal});
    window.addEventListener("resize",position,{signal});
    document.addEventListener("scroll",e => {
      if (opened && !opened.contains(e.target)) hide();
    },{capture:true,passive:true,signal});
    signal.addEventListener("abort",() => { changes.disconnect();hide(); },{once:true});
  }

  let mounted = null;
  function releasePage() {
    if (mounted) mounted.controller.abort();
    mounted = null;
  }
  function mount() {
    const current = document.body;
    if (!current || !current.dataset.slPage) return;
    decorateShell();
    if (mounted && mounted.body === current) return;
    releasePage();
    const controller = new AbortController();
    mounted = {body:current,controller};
    const hero = $("#wb-hero");
    if (hero) artwork(hero,controller.signal);
    const records = $(".sl-record-table");
    if (records) rowMenus(records,controller.signal);
    if (!quiet()) {
      const page = $("main.page",current);
      if (page) page.animate([{opacity:.62,transform:"translateY(6px)"},{opacity:1,transform:"translateY(0)"}],
        {duration:235,easing:"cubic-bezier(.2,0,0,1)"});
    }
  }
  document.addEventListener("sl:shell-ready",mount);
  document.addEventListener("turbo:before-render",releasePage);
  document.addEventListener("turbo:render",mount);
  document.addEventListener("turbo:load",mount);
  document.addEventListener("sl:sections",decorateShell);
  document.addEventListener("DOMContentLoaded",mount,{once:true});
  window.addEventListener("pagehide",releasePage);
  window.addEventListener("pageshow",mount);
  if (document.readyState !== "loading") mount();
})();
