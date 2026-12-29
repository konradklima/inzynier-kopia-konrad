/* ---- Postacie i rekwizyty historii o atakach ---- */
const AVATARS={
  anna:'<svg viewBox="0 0 48 48" aria-hidden="true"><path fill="#f1dcc0" d="M0 0h48v48H0z"/><path fill="#6f4327" d="M12.500 22.500C12.500 14 17.500 9 24 9s11.500 5 11.500 13.500V35h-23z"/><path fill="#2c7a80" d="M7 48c.8-8.600 7.600-12.500 17-12.500S40.200 39.400 41 48z"/><path fill="#eebb95" d="M20 29h8v6.500a4 4 0 0 1-8 0z"/><ellipse cx="24" cy="23.500" rx="7.600" ry="8.600" fill="#f8d2b2"/><path fill="#6f4327" d="M15.800 22.800c.4-6.600 4.400-9.800 8.700-9.800 4.500 0 7.500 3.400 7.800 9-5.200-.2-8.900-1.800-11-4.300-.9 2.600-2.700 4.400-5.500 5.100z"/><circle cx="21" cy="24.500" r="1" fill="#3a2a20"/><circle cx="27" cy="24.500" r="1" fill="#3a2a20"/><path d="M21.700 28.200c1.500 1.200 3.100 1.200 4.600 0" fill="none" stroke="#a8583f" stroke-width="1.200" stroke-linecap="round"/></svg>',
  marek:'<svg viewBox="0 0 48 48" aria-hidden="true"><path fill="#d3ddd8" d="M0 0h48v48H0z"/><path fill="#4d6b5c" d="M7 48c.8-8.600 7.600-12.500 17-12.500S40.200 39.400 41 48z"/><path fill="#e3ae88" d="M20 29h8v6.500a4 4 0 0 1-8 0z"/><ellipse cx="24" cy="23.500" rx="7.800" ry="8.800" fill="#f0c3a0"/><path fill="#2c2a2b" d="M15.600 22c-.8-7.600 3-11.500 8.600-11.500 5.800 0 9 4 8.200 11.500-1-2.700-1.700-4-2.700-5-3.600 1-7.800 1-11.200 0-1.200 1-2.100 2.400-2.900 5z"/><circle cx="21" cy="24.500" r="1" fill="#2c2a2b"/><circle cx="27" cy="24.500" r="1" fill="#2c2a2b"/><path d="M21.700 28.400c1.500 1.100 3.100 1.100 4.600 0" fill="none" stroke="#9a553d" stroke-width="1.200" stroke-linecap="round"/></svg>',
  evil:'<svg viewBox="0 0 48 48" aria-hidden="true"><path fill="#8f2f35" d="M0 0h48v48H0z"/><path fill="#1c1f28" d="M5 48c1-9.500 8-14 19-14s18 4.500 19 14z"/><path fill="#2b2f3b" d="M11 28C11 14.500 16 7 24 7s13 7.500 13 21c0 6-5.500 10.500-13 10.500S11 34 11 28z"/><ellipse cx="24" cy="26" rx="8.600" ry="9.800" fill="#efc09c"/><path fill="#14161d" d="M15.200 21.500h17.600v3.200c0 2.700-1.900 4.300-4.100 4.300-2.500 0-3.500-2.200-4.700-2.200s-2.200 2.200-4.700 2.200c-2.200 0-4.100-1.600-4.100-4.300z"/><circle cx="20" cy="25" r="1.300" fill="#fff"/><circle cx="28" cy="25" r="1.300" fill="#fff"/></svg>',
  site:'<svg viewBox="0 0 48 48" aria-hidden="true"><path fill="#22312a" d="M0 0h48v48H0z"/><path fill="#f3f6f4" d="M11 22h26v16H11z"/><path fill="#93d0a8" d="M14.500 26.500h9v7h-9z"/><path fill="#22312a" d="M27 26.500h6.500V38H27z"/><path fill="#e9f0ec" d="M12.500 11h23l3.500 9H9z"/><path fill="#2f8c50" d="M12.500 11h4.600L15 20H9zM21.700 11h4.600l.7 9h-6zM30.900 11h4.600L39 20h-6z"/><path fill="#e9f0ec" d="M9 20h6a3 3 0 0 1-6 0zM21 20h6a3 3 0 0 1-6 0zM33 20h6a3 3 0 0 1-6 0z"/><path fill="#2f8c50" d="M15 20h6a3 3 0 0 1-6 0zM27 20h6a3 3 0 0 1-6 0z"/></svg>',
  vendor:'<svg viewBox="0 0 48 48" aria-hidden="true"><path fill="#d9d4e3" d="M0 0h48v48H0z"/><path fill="#6b5f86" d="M12 13h15v25H12z"/><path fill="#85799f" d="M27 21h10v17H27z"/><path fill="#f5f1fb" d="M15 17h3.500v3.500H15zM20.500 17H24v3.500h-3.500zM15 23.500h3.500V27H15zM20.500 23.500H24V27h-3.500zM30 25h4v3h-4zM30 30.500h4v3h-4zM17 31h5v7h-5z"/></svg>',
  box:'<svg viewBox="0 0 48 48" aria-hidden="true"><path fill="#dbe3d3" d="M0 0h48v48H0z"/><rect x="10" y="15" width="28" height="19" rx="3" fill="#fff" stroke="#5a6b4d" stroke-width="2"/><path d="M11.500 17.500 24 27l12.500-9.500" fill="none" stroke="#5a6b4d" stroke-width="2" stroke-linejoin="round"/></svg>',
};
const simHost=()=>current?cleanHost(current.target):"twoj-sklep.example";
const simPath=f=>stripParam(f.path);
const CAST={
  anna:["Anna","Twoja klientka"],marek:["Marek","Twój klient"],evil:["Oszust","obca osoba"],
  site:["Twoja strona","tego klient nie widzi"],firm:["Twoja firma","wysyła faktury"],
  vendor:["Firma od czatu","jej czat działa na Twojej stronie"],box:["Poczta Anny",""],
};
function actor(who,body){
  const [name,role]=CAST[who];
  return `<div class="actor ${who}"><div class="actor-top">${AVATARS[who==="firm"?"site":who]}<div><b>${name}</b><small>${role}</small></div></div><div class="actor-body">${body}</div></div>`;
}
const [anna,marek,evil,site,firm,vendor]=["anna","marek","evil","site","firm","vendor"].map(who=>body=>actor(who,body));
const says=(text,tone="")=>`<p class="says ${tone}">${text}</p>`;
/* net: "open" bez szyfrowania, "lock" z kłódką; foreign: adres, który nie należy do Twojej strony */
function screen(url,body,{tone="",net="",foreign=false}={}){
  const mark=net==="lock"?ICONS.lock:net==="open"?"":ICONS.globe;
  return `<div class="scr ${tone}"><div class="scr-bar ${foreign?"foreign":net}">${mark}${net==="open"?"<em>Niezabezpieczona</em>":""}<span>${esc(url)}</span></div><div class="scr-body">${body}</div></div>`;
}
const CURSOR='<svg class="s-cursor" viewBox="0 0 24 24" aria-hidden="true"><path d="M5 3l14 8.500-6.200 1.300 3.700 6.600-2.900 1.600-3.700-6.600L5 19z" fill="#111b2e" stroke="#fff" stroke-width="1.600" stroke-linejoin="round"/></svg>';
const button=(label,cls="")=>`<span class="s-btn ${cls}">${label}</span>`;
const click=(label,cls="")=>`<span class="s-btn ${cls}">${label}${CURSOR}</span>`;
const field=(label,value,cls="")=>`<div class="s-field ${cls}"><small>${label}</small><span>${value}</span></div>`;
const post=(who,html)=>`<div class="s-post"><b>${who}</b>${html}</div>`;
const note=(tone,title,text="")=>`<div class="s-note ${tone}">${ICONS[tone==="bad"?"alert":tone==="safe"?"check":"info"]}<div><b>${title}</b>${text}</div></div>`;
const table=(head,rows,tone="bad")=>`<table class="s-table ${tone}"><tr>${head.map(h=>`<th>${h}</th>`).join("")}</tr>${rows.map(r=>`<tr>${r.map(c=>`<td>${c}</td>`).join("")}</tr>`).join("")}</table>`;
const list=items=>`<ul class="s-list">${items.map(([ico,text,tone])=>`<li class="${tone||""}">${ICONS[ico]}<span>${text}</span></li>`).join("")}</ul>`;
const letter=(from,subject,body,tone="")=>`<div class="s-letter ${tone}"><small>Od</small><b>${esc(from)}</b><strong>${subject}</strong>${body}</div>`;
const PASS_ICON='<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="5" y="6" width="14" height="15" rx="2"/><path d="M12 2.500V6M9 17h6"/><circle cx="12" cy="11.500" r="2.200"/></svg>';
const GUARD='<svg viewBox="0 0 24 24" aria-hidden="true"><path fill="currentColor" d="M12 1.500 21 5v6c0 5.800-3.800 9.900-9 11.500C6.800 20.900 3 16.800 3 11V5z"/><path d="M8 11.800l2.800 2.800L16 9" fill="none" stroke="#fff" stroke-width="2.400" stroke-linecap="round" stroke-linejoin="round"/></svg>';
const pass=who=>`<span class="s-pass">${PASS_ICON}przepustka ${who}</span>`;
const account=(url,opt)=>screen(url,`<h4>Dzień dobry, Anna</h4>${list([["file","Zamówienia: 12"],["globe","Adres: ul. Lipowa 4, Łódź"],["user","Telefon: 600 100 200"]])}`,opt);
