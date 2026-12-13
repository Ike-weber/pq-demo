(()=>{
const id=s=>document.getElementById(s), all=s=>[...document.querySelectorAll(s)], choices=all('.choices button'), scheme=id('scheme'), dialog=document.querySelector('dialog'), video=document.querySelector('video')
id('watch').onclick=()=>{dialog.showModal();video.currentTime=0;video.play().catch(()=>{})}
id('close').onclick=()=>dialog.close()
dialog.onclose=()=>video.pause()
function reset(){
 scheme.dispatchEvent(new Event('change'))
 for(const s of ['kv1','ops','verify'])id(s).replaceChildren()
 refresh()
}
choices.forEach((b,i)=>b.onclick=()=>{
 if(scheme.selectedIndex===i)return
 scheme.selectedIndex=i
 choices.forEach((a,j)=>a.setAttribute('aria-pressed',i===j))
 ;['pk','sig','pc'].forEach((s,j)=>id(s).textContent=(i?['32 B','7,856 B','0x0115']:['1,952 B','3,309 B','0x0113'])[j])
 reset()
})
id('reset').onclick=()=>{all('.setup input').forEach(a=>a.value=a.defaultValue);choices[0].click();reset();document.querySelector('.setup details').open=false}
all('.setup input').forEach(a=>a.oninput=()=>{if(!id('out1').hidden||!id('error').hidden)reset()})
function refresh(){
 const n=all('.result:not([hidden])').length
 const inspect=id('inspect')
 inspect.hidden=!n
 inspect.href='#out'+n
 inspect.textContent=['','Inspect account','Inspect signed operations','Inspect verification results'][n]
 id('count').textContent=n+' of 3 complete'
 all('article').forEach((a,i)=>{a.className=i<n?'done':i===n?'active':'';a.querySelector('em').textContent=i<n?'✓':i+1})
 for(const a of [...choices,...all('.setup input'),id('reset')])a.disabled=id('b1').disabled
}
new MutationObserver(refresh).observe(id('b1'),{attributes:true,attributeFilter:['disabled']})
refresh()
for(const b of all('article button'))b.addEventListener('click',e=>{
 const fail=m=>{e.stopImmediatePropagation();id('error').hidden=false;id('error').textContent=m}
 if(b===id('b1')){
 for(const k of ['salt','chain']){
 let v=id(k).value.trim()
 if(!/^(0x[\da-f]+|\d+)$/i.test(v)||BigInt(v)>(k==='chain'?9007199254740991n:2n**256n-1n)){document.querySelector('.setup details').open=true;return fail('Enter a valid whole number for '+k+'.')}
 }
 }
 if(b===id('b2')&&!/^\d+(\.\d{1,18})?$/.test(id('amount').value.trim()))return fail('Enter a non-negative amount with up to 18 decimal places.')
},true)
for(const panel of all('.result')){
 const link=document.createElement('a')
 link.href='#demo'
 link.textContent='Back to demo'
 panel.append(link)
}
id('filter').oninput=e=>{
 const rows=all('#t2 tbody tr')
 rows.forEach(r=>r.hidden=!r.textContent.toLowerCase().includes(e.target.value.trim().toLowerCase()))
 id('empty').hidden=rows.some(r=>!r.hidden)
}
})()
