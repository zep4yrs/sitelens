// SiteLens · local, read-only remediation review. No storage and no network.
// Dynamic file names, snippets, imported data and diffs stay in text nodes.
(function (host) {
  "use strict";
  const schema = "SiteLens.audit-index.v1";
  const pageSize = 30;
  function indexOfReport(report) {
    const keys = report.autofix.fingerprints;
    if (!Array.isArray(keys) || keys.length !== (report.findings || []).length ||
        keys.some(k => typeof k !== "string" || !/^[a-f0-9]{64}$/.test(k))) throw new Error("审计清单不完整。");
    return {format:schema,files:report.files,ids:Array.from(new Set(keys)).sort()};
  }
  function readIndex(value) {
    const data = value?.format === schema ? value :
      value?.autofix && Array.isArray(value.findings) ? indexOfReport(value) : null;
    if (!data || !Number.isSafeInteger(data.files) || data.files<0 || !Array.isArray(data.ids) ||
        data.ids.length>50000 || data.ids.some(k=>typeof k!=="string" || !/^[a-f0-9]{64}$/.test(k)) ||
        new Set(data.ids).size!==data.ids.length) throw new Error("请选择由 AutoFix 导出的审计清单或包含记录指纹的 JSON 报告。");
    return {format:schema,files:data.files,ids:data.ids};
  }
  function compare(previous,current) {
    const old = new Set(previous.ids), now = new Set(current.ids);
    const added = new Set(current.ids.filter(id=>!old.has(id)));
    const missing = previous.ids.filter(id=>!now.has(id)).length;
    return {added,missing,remaining:now.size-added.size,changedScope:previous.files!==current.files};
  }
  function changes(before,after) {
    // Work in code points so highlights never split a surrogate pair.
    const a=Array.from(before), b=Array.from(after);
    let start=0, end=0;
    while (start<a.length && start<b.length && a[start]===b[start]) start++;
    while (end<a.length-start && end<b.length-start && a[a.length-1-end]===b[b.length-1-end]) end++;
    return [a,b].map(s=>[s.slice(0,start).join(""),s.slice(start,s.length-end).join(""),s.slice(s.length-end).join("")]);
  }
  function node(tag,kind,text) {
    const el=document.createElement(tag);
    if (kind) el.className=kind;
    if (text!==undefined) el.textContent=String(text);
    return el;
  }
  function action(text,kind,run) {
    const b=node("button",kind,text);
    b.type="button";
    b.addEventListener("click",run);
    return b;
  }
  function download(data,type,name) {
    const url=URL.createObjectURL(new Blob([data],{type:type+";charset=utf-8"}));
    const link=node("a");
    link.download=name;
    link.href=url;
    link.hidden=true;
    link.dataset.turbo="false";
    document.body.append(link);
    try {link.click();} finally {link.remove();setTimeout(()=>URL.revokeObjectURL(url),20000);}
  }
  function codeColumn(parts,title,kind,line) {
    const col=node("div","af-source "+kind);
    const heading=node("div","af-source-head",title);
    heading.append(node("span","", "L"+line));
    const code=node("code");
    code.append(parts[0]);
    if (parts[1]) code.append(node("mark","",parts[1]));
    code.append(parts[2]);
    col.append(heading,code);
    return col;
  }
  function pair(edit) {
    const row=node("div","af-compare");
    const parts=changes(edit.before,edit.after);
    row.append(codeColumn(parts[0],"当前源码","af-old",edit.line),codeColumn(parts[1],"建议改为","af-new",edit.line));
    return row;
  }
  const glyphs = {
    patch:"M5 3h10l4 4v14H5V3ZM14 3v5h5M9 12h6m-3-3v6m-3 3h6",
    compare:"M4 4h6v16H4zM14 4h6v16h-6zM7 9v5m10-5v5",
    record:"M4 6h16M4 12h16M4 18h16M8 4v4M8 10v4M8 16v4",
    report:"M5 3h10l4 4v14H5V3ZM14 3v5h5M9 12h6M9 16h4",
    locate:"M9 5H5v4m10-4h4v4M5 15v4h4m10-4v4h-4M9 12h6m-3-3v6",
    chevron:"m6 9 6 6 6-6", save:"M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5"
  };
  function icon(name) {
    const svg=document.createElementNS("http://www.w3.org/2000/svg","svg");
    svg.setAttribute("viewBox","0 0 24 24");
    svg.setAttribute("class","af-icon");
    svg.setAttribute("aria-hidden","true");
    const path=document.createElementNS(svg.namespaceURI,"path");
    path.setAttribute("d",glyphs[name]);
    svg.append(path);
    return svg;
  }
  function command(name,glyph,run,primary) {
    const b=action(name,"af-command"+(primary?" af-main":""),run);
    b.prepend(icon(glyph));return b;
  }

  function mount({bar,list,report,locate,previous,keepIndex}) {
    const info=report.autofix, issues=report.findings || [];
    const proposals = new Map();
    for (const s of report.suggestions || []) {
      const f = issues[s.finding_index];
      if (f && s.file===f.file && s.rule===f.rule && s.line===f.line &&
          s.fingerprint===info.fingerprints?.[s.finding_index]) proposals.set(s.finding_index,s);
    }
    const rows=issues.map((f,index) => {
      const s=proposals.get(index);
      const patch=!!(s && s.verified===false && s.confidence==="high" && s.diff && s.edits?.length);
      return {f,index,s,patch,id:info.fingerprints?.[index],search:[f.file,f.title,f.rule,s?.summary || f.advice,s?.check,...(s?.steps||[])].join("\n").toLowerCase()};
    });
    const current=indexOfReport(report);
    let filter="all", limit=pageSize,comparison=null;
    const expanded=new Set();
    bar.replaceChildren(); bar.hidden=false;
    list.replaceChildren();
    const head=node("div","af-toolbar");
    const title=node("div","af-title");
    title.append(icon("patch"),node("strong","","AutoFix"),node("span","af-title-meta","修复建议"));
    const actions=node("div","af-actions");
    const helper=node("p","af-helper");
    const feedback=node("p","af-message");
    feedback.hidden=true;
    feedback.setAttribute("role","status");
    function message(text,error=false) {
      feedback.hidden=false;feedback.classList.toggle("af-failed",error);feedback.textContent=text;
      if (error && typeof host.toast==="function") host.toast(text,"err");
    }
    function save(contents,type,name,note) {
      try {download(contents,type,name);message(note);}
      catch (_) {message("下载失败，请检查当前窗口的下载权限。",true);}
    }
    function patchFile(text,filename) {
      save(text,"text/plain",filename,"已请求下载差异文件。文件含相邻源码，分享前请检查。");
    }
    const file=node("input");file.type="file";file.accept="application/json,.json";file.hidden=true;
    file.setAttribute("aria-label","选择上一次审计清单");
    const delta=node("div","af-delta");
    delta.hidden=true;
    const compareBtn=command("对比上次","compare",()=>file.click());
    const exportBtn=command("导出清单","record",()=>save(JSON.stringify(current,null,2),"application/json","SiteLens-审计清单.json","已请求下载清单，只含文件数和记录指纹。下次审计后可导入对比。"));
    exportBtn.title="仅保存记录指纹和文件数，供下一次对比";
    actions.append(compareBtn,exportBtn);
    if (info.patch) actions.append(command("导出补丁","save",()=>patchFile(info.patch,"SiteLens-AutoFix.diff")));
    if (report.review_html) {
      const btn=command("复核报告","report",()=>save(report.review_html,"text/html","SiteLens-源码复核.html","已请求下载单文件报告。报告保留相对文件名和行号，未附带源码或补丁。"),true);
      btn.title="保存单文件 HTML，离线填写复核意见";actions.append(btn);
    }
    head.append(title,actions);
    helper.textContent=issues.length ? "可预览补丁 "+info.patches+" 项，需手工判断 "+info.manual+" 项。"+(info.omitted?"另有 "+info.omitted+" 项未生成建议。":"")+"建议且未验证，不会自动修改文件。" : "本次未记录审计线索。仍可保存清单并与上一次对比。";
    if (keepIndex) {
      const pin=action("留作下次对照","af-text af-pin",()=>{
        const on=pin.getAttribute("aria-pressed")!=="true";
        keepIndex(on?current:null);
        pin.setAttribute("aria-pressed",String(on));
        pin.textContent=on?"取消留存":"留作下次对照";
        message(on?"已在本页暂存文件数和记录指纹。重新选择修改后的文件并开始审计，完成后自动对比一次。":"已清除临时对照清单。");
      });
      pin.setAttribute("aria-pressed","false");
      pin.title="只在当前页面保留到下次审计完成，刷新页面即清除";
      helper.append(" ",pin);
    }
    bar.append(head,helper,feedback,file,delta);
    const shell=node("section","af-shell");
    shell.setAttribute("aria-label","源码审计发现与修复建议");
    list.append(shell);
    const controls=node("div","af-controls");
    const segments=node("div","af-segments");
    segments.setAttribute("role","group");segments.setAttribute("aria-label","筛选修复建议");
    const search=node("input","af-search");
    search.type="search";search.placeholder="搜索文件、规则或建议";search.autocomplete="off";
    search.setAttribute("aria-label","搜索文件、规则或建议");
    const stream=node("div","af-stream");
    const more=action("显示更多","af-more",()=>{limit+=pageSize;draw();});
    const status=node("span","af-sr");
    status.setAttribute("role","status");
    controls.append(segments,search,status);shell.append(controls,stream,more);
    const buttons=new Map();
    function tab(id,text) {
      const b=action(text,"af-segment",()=>{filter=id;limit=pageSize;draw();});
      b.dataset.filter=id;
      const count=node("span");
      b.append(count);buttons.set(id,b);segments.append(b);
    }
    tab("all","全部");tab("patch","有补丁");tab("manual","人工判断");tab("added","本次新增");
    search.addEventListener("input",()=>{limit=pageSize;draw();});
    function sampleRow({f,index,s,patch,id}) {
      const details=node("details","af-item");
      details.dataset.row=String(index);
      const summary=node("summary","af-row");
      const sev=String(f.severity||"").toLowerCase();
      const names={critical:"严重",high:"高危",medium:"中危",low:"低危",info:"提示"};
      const level=Object.hasOwn(names,sev)?sev:"info";
      const label=node("span","af-sev af-sev-"+level,names[level]);
      const text=node("div","af-item-text");
      const line=node("div","af-name",f.title || f.rule);
      if (comparison?.added.has(id)) line.append(node("span","af-added","新增"));
      const meta=node("div","af-location");
      meta.append(node("span","",f.rule),node("span","",f.file+" · L"+f.line));
      text.append(line,meta);
      const badge=node("span","af-kind"+(patch?" af-ready":""),patch?"可预览补丁":s?"人工判断":"未生成建议");
      summary.append(label,text,badge,icon("chevron"));
      details.append(summary);
      function populate() {
        if (details.children.length>1) return;
        const content=node("div","af-body");
        const heading=node("div","af-explain");
        heading.append(node("p","",s?.summary || f.advice || "请对照原始代码，核对这项记录。"));
        const jump=command("定位源码","locate",()=>locate(f.file,f.line));
        jump.setAttribute("aria-label","定位 "+f.file+" 第 "+f.line+" 行");
        heading.append(jump);content.append(heading);
        if (patch) {
          for (const edit of s.edits) content.append(pair(edit));
          const foot=node("div","af-foot");
          const one=action("下载这项补丁","af-text",()=>patchFile(s.diff,"SiteLens-"+(index+1)+".diff"));
          one.prepend(icon("save"));
          foot.append(node("span","", "建议且未验证 · 补丁包含相邻源码"),one);
          content.append(foot);
        } else if (s?.steps?.length) {
          const steps=node("ol","af-steps");
          steps.setAttribute("aria-label","人工处理步骤");
          for (const step of s.steps) steps.append(node("li","",step));
          content.append(steps);
        } else if (s) {
          content.append(node("p","af-reason",s.reason));
        }
        if (s?.check) {
          const check=node("div","af-check");
          check.append(node("strong","","复核步骤"),node("span","",s.check));
          content.append(check);
        }
        details.append(content);
      }
      if (expanded.has(index)) {populate();details.open=true;}
      details.addEventListener("toggle",()=>{
        if (!details.isConnected) return;
        if (details.open) {populate();expanded.add(index);} else expanded.delete(index);
      });
      return details;
    }
    function draw() {
      const q=search.value.trim().toLowerCase();
      const pool=q?rows.filter(row=>row.search.includes(q)):rows;
      const patchCount=pool.filter(row=>row.patch).length;
      const match={all:pool.length,patch:patchCount,manual:pool.length-patchCount,
        added:comparison ? pool.filter(row=>comparison.added.has(row.id)).length : 0};
      for(const [key,b] of buttons){
        b.hidden=key==="added"&&!comparison;
        b.setAttribute("aria-pressed",String(key===filter));
        b.querySelector("span").textContent=String(match[key]);
      }
      const shown=pool.filter(row=>filter==="all" || (filter==="patch"&&row.patch) ||
        (filter==="manual"&&!row.patch) || (filter==="added"&&comparison?.added.has(row.id)));
      stream.replaceChildren();
      const frag=document.createDocumentFragment();
      for (const row of shown.slice(0,limit)) frag.append(sampleRow(row));
      if (!shown.length) {
        const p=node("div","af-empty",rows.length?"没有符合当前条件的记录。":"本次没有可展示的审计线索。");
        if (rows.length) p.append(action("清除筛选","af-text",()=>{search.value="";filter="all";limit=pageSize;draw();search.focus();}));
        frag.append(p);
      }
      stream.append(frag);
      more.hidden=limit>=shown.length;
      if (!more.hidden) more.textContent="继续显示 "+Math.min(pageSize,shown.length-limit)+" 项 · 剩余 "+(shown.length-limit)+" 项";
      status.textContent="找到 "+shown.length+" 项";
    }
    function showDelta(previous) {
      comparison=compare(previous,current);
      delta.replaceChildren();
      delta.hidden=false;
      const report=node("div","af-change-summary");
      for(const [caption,count] of [["本次新增",comparison.added.size],["仍然存在",comparison.remaining],["本次未出现",comparison.missing]]) {
        const stat=node("span","",caption);stat.append(node("strong","",count));report.append(stat);
      }
      report.append(action("结束对比","af-text",()=>{
        comparison=null;delta.hidden=true;delta.replaceChildren();
        if(filter==="added") filter="all";
        draw();compareBtn.focus();
      }));
      delta.append(report,node("p","",(comparison.changedScope?"两次文件数量不同，请确认审计范围。":"")+"按记录指纹匹配。文件改名或行号变化也会让旧记录消失，仍需人工复核。"));
      draw();
    }
    file.addEventListener("change",async ()=>{
      const chosen=file.files?.[0];
      file.value="";
      if (!chosen) return;
      try {
        if (chosen.size>16*1024*1024) throw new Error("文件超过 16 MB，请使用仅含指纹的清单。");
        const previous=readIndex(JSON.parse(await chosen.text()));
        if (!file.isConnected) return;
        feedback.hidden=true;
        showDelta(previous);
      } catch (e) {
        if(file.isConnected) message(e instanceof SyntaxError?"文件不是有效的 JSON，请重新选择审计清单。":e.message,true);
      }
    });
    const first=rows.find(row=>row.patch) || rows[0];
    if (first && first.index<pageSize) expanded.add(first.index);
    if (previous) showDelta(previous);
    else draw();
  }
  host.slFixReview={mount,changes,readIndex,indexOfReport,compare};
})(typeof window!=="undefined"?window:globalThis);
