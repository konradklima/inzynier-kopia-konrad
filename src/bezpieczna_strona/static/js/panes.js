/* Układ z panelem bocznym: po lewej treść, po prawej szczegóły */
const splitHtml=(main,side,id="")=>`<div class="split"><div class="pane">${main}</div><aside class="pane side-pane" ${id?`id="${id}"`:""} aria-label="Szczegóły">${side}</aside></div>`;
const hasSidePane=()=>window.matchMedia("(min-width:1101px)").matches;
/* Wiersze „nazwa, wartość”. Wartość jest gotowym HTML-em. */
const factRows=rows=>`<dl class="fact-rows">${rows.filter(r=>r&&r[1]!=="").map(([name,value])=>`<div><dt>${name}</dt><dd>${value}</dd></div>`).join("")}</dl>`;
/* Pusta lista: ikona, zdanie i co dalej */
const blankHtml=(icon,title,text)=>`<div class="blank">${ICONS[icon]}<b>${title}</b><p>${text}</p></div>`;
const paneSection=(title,html,action="")=>`<section class="pane-sec"><div class="sec-head"><h2>${title}</h2>${action}</div>${html}</section>`;
