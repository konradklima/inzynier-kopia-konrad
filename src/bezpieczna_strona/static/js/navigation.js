let msgTimer=null, msgKind="";
function scheduleMsgHide(ms){
  clearTimeout(msgTimer);msgTimer=null;
  if(ms>0)msgTimer=setTimeout(()=>clearMsg(),ms);
}
function setMsg(kind,html){
  const m=$("#msg");
  if(!m)return;
  clearTimeout(msgTimer);msgTimer=null;
  msgKind=kind;
  const isLoading=kind==="info"&&/class=["']spin["']/.test(html);
  const ico=isLoading?"":`<span class="msg-ico">${kind==="ok"?ICONS.check:ICONS.info}</span>`;
  const closeBtn='<button type="button" class="msg-close" onclick="clearMsg()" aria-label="Zamknij">×</button>';
  m.innerHTML=`${ico}<div class="msg-body">${html}</div>${closeBtn}`;
  m.className="msg show "+kind+(isLoading?" loading":"");
  m.onmouseenter=()=>{if(!isLoading){clearTimeout(msgTimer);msgTimer=null}};
  m.onmouseleave=()=>{if(msgKind==="ok")scheduleMsgHide(2200);else if(msgKind==="info"&&!isLoading)scheduleMsgHide(2600);else if(msgKind==="err")scheduleMsgHide(3500)};
  if(kind==="ok")scheduleMsgHide(html.includes("link-btn")?9000:3600);
  else if(kind==="info"&&!isLoading)scheduleMsgHide(5000);
  else if(kind==="err")scheduleMsgHide(6000);
}
function clearMsg(){
  clearTimeout(msgTimer);msgTimer=null;msgKind="";
  const m=$("#msg");if(m)m.className="msg";
}
async function api(path,opt){const r=await fetch(path,opt);const d=await r.json();if(!r.ok)throw new Error(d.error||"Coś poszło nie tak. Spróbuj jeszcze raz.");return d}

function openMobileNav(){
  const sb=$("#app-sidebar"), bd=$("#nav-backdrop"), btn=$("#mobile-menu-btn");
  if(!sb)return;
  sb.classList.add("mobile-open");
  if(bd)bd.classList.add("show");
  if(btn)btn.setAttribute("aria-expanded","true");
  document.body.classList.add("nav-open");
}
function closeMobileNav(){
  const sb=$("#app-sidebar"), bd=$("#nav-backdrop"), btn=$("#mobile-menu-btn");
  if(sb)sb.classList.remove("mobile-open");
  if(bd)bd.classList.remove("show");
  if(btn)btn.setAttribute("aria-expanded","false");
  document.body.classList.remove("nav-open");
}
function toggleMobileNav(){
  const sb=$("#app-sidebar");
  if(sb&&sb.classList.contains("mobile-open"))closeMobileNav();
  else openMobileNav();
}
document.addEventListener("keydown",e=>{if(e.key==="Escape")closeMobileNav()});
window.addEventListener("resize",()=>{if(window.innerWidth>900)closeMobileNav()});

document.querySelectorAll("nav a").forEach(a=>a.onclick=()=>go(a.dataset.view));

function go(v,extra){
  closeMobileNav();closeMenu();
  const from=view;
  view=v;
  if(v==="learn")learnCat=typeof extra==="string"?extra:"";
  if(v==="detail"&&typeof extra==="number")detailIdx=extra;
  if(v==="scan"&&typeof extra==="string")scanDraft.url=cleanHost(extra);
  if(v!=="threats"&&v!=="detail"){threatPage=null;threatStatusFilter="todo";openGroups=null}
  document.querySelectorAll("nav a").forEach(a=>a.classList.toggle("on",a.dataset.view===(VIEW_PARENT[v]||v)));
  render();
  if(from!==v)$("#view").scrollTop=0;
  enterView(from,v);
}

function _originForRescan(target){
  try{
    const raw=String(target||"").trim();
    const withProto=/^https?:\/\//i.test(raw)?raw:("http://"+raw);
    const u=new URL(withProto);
    return u.origin.replace(/host\.docker\.internal/i,"localhost");
  }catch(_){return ""}
}
function openNewScan(prefillUrl="",fromScan=null){
  const src=(fromScan&&typeof fromScan==="object")?fromScan:null;
  const rawUrl=src?(src.target||prefillUrl):prefillUrl;
  const opts=(src&&src.options&&typeof src.options==="object")?src.options:{};
  scanDraft.url=rawUrl?cleanHost(rawUrl):"";
  scanDraft.mode=(src&&MODE_META[src.mode])?src.mode:(MODE_META[prefs.mode]?prefs.mode:"baseline");
  scanDraft.ajax=(typeof opts.ajax==="boolean")?opts.ajax:!!prefs.ajax;
  scanDraft.spiderMin=(typeof opts.spider_minutes==="number"&&opts.spider_minutes>0)?opts.spider_minutes:(prefs.spiderMin||0);
  scanDraft.scanMin=(typeof opts.max_scan_minutes==="number"&&opts.max_scan_minutes>0)?opts.max_scan_minutes:(prefs.scanMin||0);
  scanDraft.rescanFromId=src&&src.id?src.id:null;
  scanDraft.discoverError="";
  scanDraft.sectionQuery="";
  if(Array.isArray(opts.sections)&&opts.sections.length>0){
    const origin=_originForRescan(rawUrl);
    const secUrls=opts.sections.map(s=>{
      const str=String(s||"/");
      if(/^https?:\/\//i.test(str))return str.replace(/host\.docker\.internal/i,"localhost");
      return origin+(str.startsWith("/")?str:("/"+str));
    });
    scanDraft.scopeMode="selected";
    scanDraft.depth=Number(opts.depth)||3;
    scanDraft.selectedSections=[...new Set(secUrls)];
    scanDraft.discovered={
      total:scanDraft.selectedSections.length,
      from_sitemap:false,
      sections:scanDraft.selectedSections.map(u=>{
        let p="/";
        try{p=new URL(u).pathname||"/"}catch(_){}
        const seg=p==="/"?"Strona główna":p.replace(/^\/|\/$/g,"");
        return {url:u,path:p,label:seg||"Dział",count:1,in_menu:true};
      }),
    };
    scanDraft.discoveredFor=scanDraft.url;
  }else{
    scanDraft.scopeMode="all";
    scanDraft.discovered=null;
    scanDraft.discoveredFor="";
    scanDraft.selectedSections=[];
    scanDraft.depth=3;
  }
  go("scan");
  setTimeout(()=>{const inp=$("#url");if(inp){inp.focus();if(rawUrl)inp.select()}},30);
}
