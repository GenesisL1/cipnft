/* Native portal navigation and deep links to the short protocol notes. */
(function(){
  "use strict";
  const menu=document.querySelector(".front-mobile-nav");
  menu.querySelectorAll("a").forEach(a=>a.addEventListener("click",()=>menu.removeAttribute("open")));
  document.addEventListener("keydown",e=>{if(e.key==="Escape"&&menu.open){menu.open=false;menu.querySelector("summary").focus();}});
  document.addEventListener("click",e=>{if(menu.open&&!menu.contains(e.target))menu.open=false;});
  function openSection(){const id=location.hash.slice(1);if(id==="security"||id==="exchange"){const detail=document.getElementById(id);if(detail)detail.open=true;}}
  window.addEventListener("hashchange",openSection);openSection();
})();
