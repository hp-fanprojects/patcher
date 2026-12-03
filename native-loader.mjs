// Shared bounded decoder bridge for the verified local XDelta3 WebAssembly module.
export function xdeltaTargetSize(p) {
 const MAX=128*1024*1024;let i=0,total=0,windows=0;
 const fail=m=>{throw Error('XDelta: '+m)};
 const byte=()=>{if(i>=p.length)fail('arquivo truncado');return p[i++]};
 const num=()=>{let n=0;for(let j=0;j<5;j++){let b=byte();n=n*128+(b&127);if(n>MAX*4)fail('inteiro inválido');if(!(b&128))return n}fail('inteiro inválido')};
 const skip=n=>{if(n<0||n>p.length-i)fail('seção truncada');i+=n};
 if(p.length>MAX||byte()!==214||byte()!==195||byte()!==196||byte()!==0)fail('cabeçalho inválido');
 let h=byte();if(h&~7)fail('cabeçalho desconhecido');if(h&1)byte();if(h&2)fail('tabela personalizada não suportada');if(h&4)skip(num());
 while(i<p.length){if(++windows>65536)fail('janelas demais');const w=byte();if((w&~7)||(w&3)===3)fail('janela inválida');if(w&3){num();num()}const n=num(),start=i;let size=num();if(size>MAX-total||i>start+n)fail('saída acima do limite');total+=size;skip(start+n-i)}
 if(!total)fail('saída vazia');return total;
}
export async function decodeNative(src,patch,create) {
 const MAX=128*1024*1024;
 if(!src.length||src.length>MAX||patch.length>MAX)throw Error('XDelta: arquivo acima do limite de 128 MiB.');
 const size=xdeltaTargetSize(patch),m=await create(),ptr=[];
 try{
  for(const n of [src.length,patch.length,size]){const v=m._malloc(n);if(!v)throw Error('Memória insuficiente para aplicar XDelta.');ptr.push(v)}
  const [s,p,o]=ptr;m.HEAPU8.set(src,s);m.HEAPU8.set(patch,p);
  const written=m._hp_decode(s,src.length,p,patch.length,o,size);
  if(written!==size)throw Error('XDelta: patch inválido ou jogo-base incompatível.');
  return m.HEAPU8.slice(o,o+written);
 }finally{for(const v of ptr)m._free(v)}
}
