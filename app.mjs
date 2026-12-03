import {apply,MAX} from './engine.mjs';
const $=id=>document.getElementById(id);
$('go').addEventListener('click',async()=>{
 const b=$('go'), status=$('status'); b.disabled=true;
 try{
  const rom=$('rom').files[0],patch=$('patch').files[0],hash=$('hash').value.trim().toLowerCase();
  if(!rom||!patch)throw Error('Selecione os dois arquivos.');
  if(!/^[a-f0-9]{64}$/.test(hash))throw Error('Informe o SHA-256 confirmado pelo desenvolvedor.');
  if(rom.size>MAX||patch.size>MAX)throw Error('Limite: 128 MiB por arquivo.');
  const ext=rom.name.match(/\.(gb|gbc|gba|nds)$/i);if(!ext)throw Error('Extensão do jogo-base inválida.');
  status.textContent='Verificando o jogo-base…';
  const src=new Uint8Array(await rom.arrayBuffer());
  const actual=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',src)),x=>x.toString(16).padStart(2,'0')).join('');
  if(actual!==hash)throw Error('Jogo-base incompatível: SHA-256 diferente.');
  const out=apply(src,new Uint8Array(await patch.arrayBuffer()));
  const url=URL.createObjectURL(new Blob([out],{type:'application/octet-stream'}));
  const a=document.createElement('a');a.href=url;a.download='hp-patched'+ext[0].toLowerCase();a.click();setTimeout(()=>URL.revokeObjectURL(url),30000);
  status.textContent='Patch aplicado com sucesso. Arquivo preparado para download.';
 }catch(e){status.textContent=e.message}finally{b.disabled=false}
});