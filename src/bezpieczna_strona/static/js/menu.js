/* Rozwijane listy w stylu panelu, dla pól <select> i przycisków z kilkoma działaniami.
   Pole zostaje zwykłym <select>, więc na telefonie otwiera się lista systemowa, wygodniejsza pod palcem. */
let openedMenu=null;
const mouseUsed=window.matchMedia("(pointer:fine)");

function closeMenu(refocus=false){
  if(!openedMenu)return;
  const {box,anchor}=openedMenu;
  openedMenu=null;
  box.remove();
  anchor.setAttribute("aria-expanded","false");
  if(refocus&&anchor.isConnected)anchor.focus({preventScroll:true});
}
/* Pozycja listy: {name, note, icon, danger, pick}, a przy wyborze jednej z wartości {name, note, on}. */
function showMenu(anchor,items,onPick=item=>item.pick()){
  const again=openedMenu&&openedMenu.anchor===anchor;
  closeMenu();
  if(again)return;
  const choice=items.some(x=>"on" in x), box=document.createElement("div");
  box.className="menu";
  box.setAttribute("role",choice?"listbox":"menu");
  box.innerHTML=items.map(x=>`<button type="button" tabindex="-1" class="${x.danger?"danger":""}" role="${choice?"option":"menuitem"}" ${choice?`aria-selected="${x.on}"`:""}>
    <span class="menu-ico">${choice?(x.on?ICONS.check:""):ICONS[x.icon]||""}</span><span>${esc(x.name)}${x.note?`<small>${esc(x.note)}</small>`:""}</span></button>`).join("");
  document.body.append(box);
  openedMenu={box,anchor,top:anchor.getBoundingClientRect().top};
  anchor.setAttribute("aria-expanded","true");
  placeMenu(box,anchor.getBoundingClientRect());
  const buttons=[...box.children];
  (buttons[items.findIndex(x=>x.on)]||buttons[0]).focus({preventScroll:true});
  box.onpointermove=e=>{const b=e.target.closest("button");if(b)b.focus({preventScroll:true})};
  box.onkeydown=e=>moveInMenu(e,buttons);
  box.onclick=e=>{
    const item=items[buttons.indexOf(e.target.closest("button"))];
    if(!item)return;
    closeMenu(true);
    onPick(item);
  };
}
function placeMenu(box,at){
  box.style.minWidth=`${at.width}px`;
  const {offsetWidth:w,offsetHeight:h}=box, fitsBelow=innerHeight-at.bottom>=h+12||at.top<h+12;
  const left=at.left+w>innerWidth-8?at.right-w:at.left;
  box.style.left=`${Math.max(8,left)}px`;
  box.style.top=`${fitsBelow?at.bottom+4:at.top-h-4}px`;
}
function moveInMenu(e,buttons){
  if(e.key==="Tab"){closeMenu(true);return}
  e.stopPropagation();
  if(e.key==="Escape"){closeMenu(true);return}
  const at=buttons.indexOf(document.activeElement), last=buttons.length-1;
  const next={ArrowDown:Math.min(at+1,last),ArrowUp:Math.max(at-1,0),Home:0,End:last}[e.key]
    ??(e.key.length===1&&e.key!==" "?buttons.findIndex(b=>b.textContent.trim().toLowerCase().startsWith(e.key.toLowerCase())):-1);
  if(next<0)return;
  e.preventDefault();
  buttons[next].focus();
}
function openSelect(select){
  const items=[...select.options].map(o=>({name:o.textContent.trim(),note:o.dataset.note,on:o.selected,value:o.value}));
  showMenu(select,items,({value})=>{
    if(select.value===value)return;
    select.value=value;
    select.dispatchEvent(new Event("change",{bubbles:true}));
    const redrawn=!select.isConnected&&select.id&&$(`#${select.id}`);
    if(redrawn)redrawn.focus({preventScroll:true});
  });
}
document.addEventListener("mousedown",e=>{
  if(openedMenu&&!e.target.closest(".menu")&&!openedMenu.anchor.contains(e.target))closeMenu();
  const select=e.target.closest("select");
  if(e.button||!select||select.disabled||!mouseUsed.matches)return;
  e.preventDefault();
  select.focus({preventScroll:true});
  openSelect(select);
});
document.addEventListener("keydown",e=>{
  if(!e.target.matches("select")||!["ArrowDown","ArrowUp","Enter"," "].includes(e.key)||!mouseUsed.matches)return;
  e.preventDefault();
  openSelect(e.target);
});
/* Zdarzenie potrafi przyjść po otwarciu listy, więc liczy się to, czy przycisk naprawdę się przesunął. */
document.addEventListener("scroll",()=>{
  if(openedMenu&&Math.abs(openedMenu.anchor.getBoundingClientRect().top-openedMenu.top)>2)closeMenu();
},true);
window.addEventListener("resize",()=>closeMenu());
