/* Ruch: wejście widoku, liczniki i przesuwanie zaznaczenia */
const VIEW_ORDER=["dash","threats","domain","scan","history","learn","settings"];
function enterView(from,to){
  if(reducedMotion()||from===to)return;
  const deeper=!!VIEW_PARENT[to], back=!!VIEW_PARENT[from]&&!deeper;
  const down=VIEW_ORDER.indexOf(to)>=VIEW_ORDER.indexOf(from);
  const start=deeper?"translateX(26px)":back?"translateX(-26px)":`translateY(${down?14:-14}px)`;
  $("#view").animate([{opacity:0,transform:start},{opacity:1,transform:"none"}],{duration:230,easing:"cubic-bezier(.2,.7,.2,1)"});
}
function countUp(el){
  const to=Number(el.dataset.count), t0=performance.now();
  if(reducedMotion()||!to){el.textContent=to;return}
  const frame=t=>{
    const k=Math.min(1,(t-t0)/700);
    el.textContent=Math.round(to*(1-Math.pow(1-k,3)));
    if(k<1&&el.isConnected)requestAnimationFrame(frame);
  };
  el.textContent=0;
  requestAnimationFrame(frame);
}
function bump(el){
  el.classList.remove("bump");void el.offsetWidth;el.classList.add("bump");
}
function slideSegments(){
  document.querySelectorAll("#view [data-seg]").forEach(seg=>{
    const on=seg.querySelector(".on"), key=seg.dataset.seg, last=segSpot[key];
    if(!on)return;
    segSpot[key]={x:on.offsetLeft,w:on.offsetWidth};
    if(!last||last.x===on.offsetLeft||reducedMotion())return;
    on.animate([{transform:`translateX(${last.x-on.offsetLeft}px)`,right:`${on.offsetWidth-last.w}px`},{transform:"none",right:"0"}],
      {duration:240,easing:"cubic-bezier(.3,.9,.3,1)",pseudoElement:"::before"});
  });
}

if(sysDarkQuery){
  const onSysChange=()=>{if(prefs.theme==="system"){applyAppearance();updateStatusBar()}};
  if(sysDarkQuery.addEventListener)sysDarkQuery.addEventListener("change",onSysChange);
  else if(sysDarkQuery.addListener)sysDarkQuery.addListener(onSysChange);
}
applyAppearance();

function playDoneSound(){
  try{
    const Ctx=window.AudioContext||window.webkitAudioContext;
    if(!Ctx)return;
    const ctx=new Ctx();
    const tone=(freq,start,dur)=>{
      const osc=ctx.createOscillator(), gain=ctx.createGain();
      osc.type="sine";osc.frequency.value=freq;
      gain.gain.setValueAtTime(0.001,start);
      gain.gain.exponentialRampToValueAtTime(0.11,start+0.02);
      gain.gain.exponentialRampToValueAtTime(0.0001,start+dur);
      osc.connect(gain);gain.connect(ctx.destination);
      osc.start(start);osc.stop(start+dur);
    };
    const t=ctx.currentTime;
    tone(587.33,t,0.18);
    tone(880.0,t+0.13,0.28);
  }catch(_){}
}
async function sendSystemNotificationFallback(title,body){
  try{
    await api("/api/notify",{
      method:"POST",
      headers:{"Content-Type":"application/json"},
      body:JSON.stringify({title,body}),
    });
  }catch(_){}
}
function sendDoneNotification(target){
  if(!prefs.notify)return;
  const title=`${APP_SHORT}: skan zakończony`;
  const body=`Wyniki dla ${cleanHost(target)} są gotowe.`;
  let sentBrowser=false;
  try{
    if("Notification" in window&&Notification.permission==="granted"){
      new Notification(title,{body});
      sentBrowser=true;
    }
  }catch(_){}
  if(!sentBrowser){
    sendSystemNotificationFallback(title,body);
  }
}
