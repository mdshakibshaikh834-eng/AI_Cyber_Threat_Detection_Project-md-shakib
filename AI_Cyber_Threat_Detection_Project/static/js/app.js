document.addEventListener("DOMContentLoaded",()=>{
 const form=document.getElementById("detectForm"); if(!form)return;
 const result=document.getElementById("result");
 form.addEventListener("submit",async e=>{
  e.preventDefault();
  const data=Object.fromEntries(new FormData(form).entries());
  Object.keys(data).forEach(k=>data[k]=Number(data[k]));
  result.style.display="block"; result.innerHTML="<p>Analyzing telemetry...</p>";
  try{
   const res=await fetch("/api/detect",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(data)});
   const out=await res.json(); if(!res.ok)throw new Error(out.error||"Detection failed");
   const cls=out.label.includes("Threat")?"danger":"good";
   result.innerHTML=`<h2>Detection Result</h2><div class="stat ${cls}">${out.label}</div>
   <p><b>Risk score:</b> ${out.risk_score}/100</p><p><b>Model confidence:</b> ${out.confidence}%</p>
   <p class="muted">${out.recommendation}</p><a class="btn secondary" href="/history">View History</a>`;
  }catch(err){result.innerHTML=`<div class="alert">${err.message}</div>`}
 });
});
