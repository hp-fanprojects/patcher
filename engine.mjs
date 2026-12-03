// H!P Patcher: local IPS/BPS/UPS, bounded allocations.
export const MAX=128*1024*1024;
const err=m=>{throw new Error(m)};
const crcTable=Uint32Array.from({length:256},(_,i)=>{for(let j=0;j<8;j++)i=i&1?(i>>>1)^0xedb88320:i>>>1;return i>>>0});
export function crc32(a){let c=0xffffffff;for(const b of a)c=(c>>>8)^crcTable[(c^b)&255];return (c^0xffffffff)>>>0}
function u32(a,p){if(p<0||p+4>a.length)err("Checksum ausente");return new DataView(a.buffer,a.byteOffset,a.byteLength).getUint32(p,true)}
function alloc(n){if(!Number.isSafeInteger(n)||n<0||n>MAX)err("Tamanho inválido ou acima de 128 MiB");return new Uint8Array(n)}
function reader(a,end){let p=4;return {get pos(){return p},byte(){if(p>=end)err("Patch truncado");return a[p++]},num(){let v=0,s=1;for(let i=0;i<8;i++){const b=this.byte();v+=(b&127)*s;if(v>Number.MAX_SAFE_INTEGER)err("Número inválido");if(b&128)return v;s*=128;v+=s}err("Número inválido")},skip(n){if(n<0||p+n>end)err("Metadados inválidos");p+=n}}}
function check(a,b){if(crc32(a)!==b)err("Checksum incompatível")}
function ips(src,p){let i=5,records=[],size=src.length;const byte=()=>{if(i>=p.length)err("IPS truncado");return p[i++]};const n=k=>{let v=0;while(k--)v=v*256+byte();return v};while(true){const off=n(3);if(off===0x454f46)break;let len=n(2),data=null,value=0;if(!len){len=n(2);if(!len)err("RLE inválido");value=byte()}else{if(i+len>p.length)err("IPS truncado");data=p.subarray(i,i+len);i+=len}size=Math.max(size,off+len);if(size>MAX)err("Saída muito grande");records.push({off,len,data,value})}if(p.length-i===3)size=n(3);if(i!==p.length)err("Dados extras no IPS");const out=alloc(size);out.set(src.subarray(0,size));for(const r of records){if(r.off>=size)continue;const len=Math.min(r.len,size-r.off);if(r.data)out.set(r.data.subarray(0,len),r.off);else out.fill(r.value,r.off,r.off+len)}return out}
function bps(src,p){const end=p.length-12;if(end<4)err("BPS truncado");check(p.subarray(0,p.length-4),u32(p,p.length-4));check(src,u32(p,end));const r=reader(p,end),s=r.num(),t=r.num();if(s!==src.length)err("Tamanho da ROM incompatível");const out=alloc(t);r.skip(r.num());let o=0,sp=0,tp=0;const signed=n=>n%2?-Math.floor(n/2):Math.floor(n/2);while(o<t){const cmd=r.num(),mode=cmd%4,len=Math.floor(cmd/4)+1;if(len>t-o)err("Comando excede saída");if(mode===0){if(o+len>src.length)err("Leitura inválida");out.set(src.subarray(o,o+len),o);o+=len}else if(mode===1){for(let j=0;j<len;j++)out[o++]=r.byte()}else if(mode===2){sp+=signed(r.num());if(sp<0||sp+len>src.length)err("Cópia inválida");out.set(src.subarray(sp,sp+len),o);sp+=len;o+=len}else{tp+=signed(r.num());for(let j=0;j<len;j++){if(tp<0||tp>=o)err("Cópia de saída inválida");out[o++]=out[tp++]}}}if(r.pos!==end)err("BPS com dados extras");check(out,u32(p,end+4));return out}
function ups(src,p){const end=p.length-12;if(end<4)err("UPS truncado");check(p.subarray(0,p.length-4),u32(p,p.length-4));check(src,u32(p,end));const r=reader(p,end),s=r.num(),t=r.num();if(s!==src.length)err("Tamanho da ROM incompatível");const out=alloc(t);out.set(src.subarray(0,t));let off=0;while(r.pos<end){off+=r.num();if(off>=Math.max(s,t))err("Offset UPS inválido");let b;while((b=r.byte())!==0){if(off>=Math.max(s,t))err("UPS excede saída");if(off<t)out[off]=(src[off]||0)^b;off++}off++}check(out,u32(p,end+4));return out}
function decodeXdelta(src,p){
 const max=128*1024*1024, fail=m=>{throw Error("XDelta: "+m)};
 function rd(a,start=0,end=a.length){let i=start;return {get pos(){return i},get left(){return end-i},byte(){if(i>=end)fail("arquivo truncado");return a[i++]},num(){let v=0;for(let k=0;k<5;k++){let b=this.byte();v=v*128+(b&127);if(v>max*4)fail("inteiro acima do limite");if(!(b&128))return v}fail("inteiro inválido")},take(n){if(n<0||n>end-i)fail("seção truncada");let b=a.subarray(i,i+n);i+=n;return b}}}
 if(src.length>max||p.length>max)fail("limite de 128 MiB");
 const r=rd(p);if(r.byte()!==214||r.byte()!==195||r.byte()!==196||r.byte()!==0)fail("cabeçalho VCDIFF inválido");
 const header=r.byte();if(header&~7)fail("cabeçalho desconhecido");if(header&1)r.byte();if(header&2)fail("tabela de códigos personalizada não suportada");if(header&4)r.take(r.num());
 const table=[[[0,0,0]],[[1,0,0]]];for(let n=1;n<=17;n++)table.push([[1,n,0]]);
 for(let m=0;m<9;m++){table.push([[2,0,m]]);for(let n=4;n<=18;n++)table.push([[2,n,m]])}
 for(let m=0;m<6;m++)for(let a=1;a<=4;a++)for(let c=4;c<=6;c++)table.push([[1,a,0],[2,c,m]]);
 for(let m=6;m<9;m++)for(let a=1;a<=4;a++)table.push([[1,a,0],[2,4,m]]);
 for(let m=0;m<9;m++)table.push([[2,4,m],[1,1,0]]);
 let out=new Uint8Array(0),total=0,windows=0;
 while(r.left){
  if(++windows>65536)fail("janelas demais");const w=r.byte();if((w&~7)||(w&3)===3)fail("indicador de janela inválido");
  let len=0,off=0,source=null;if(w&3){len=r.num();off=r.num();source=(w&1)?src:out;if(off> ((w&1)?src.length:total)||len>((w&1)?src.length:total)-off)fail("segmento de origem inválido")}
  const delta=rd(r.take(r.num()));const size=delta.num();if(size>max-total)fail("saída acima de 128 MiB");if(delta.byte()!==0)fail("compressão secundária não suportada");
  const dl=delta.num(),il=delta.num(),al=delta.num();let checksum=null;if(w&4){checksum=0;for(let k=0;k<4;k++)checksum=checksum*256+delta.byte()}
  const data=rd(delta.take(dl)),inst=rd(delta.take(il)),addr=rd(delta.take(al));if(delta.left)fail("dados extras na janela");
  if(total+size>out.length){const next=new Uint8Array(Math.min(max,Math.max(total+size,out.length*2,1024)));next.set(out.subarray(0,total));out=next;if(w&2)source=out}
  let written=0,nearIndex=0;const near=new Uint32Array(4),same=new Uint32Array(768);
  while(inst.left){for(const [kind,fixed,mode] of table[inst.byte()]){
   const n=fixed||inst.num();if(!n||n>size-written)fail("instrução excede janela");
   if(kind===0){out.fill(data.byte(),total+written,total+written+n);written+=n}
   else if(kind===1){out.set(data.take(n),total+written);written+=n}
   else{let a;if(mode===0)a=addr.num();else if(mode===1)a=len+written-addr.num();else if(mode<=5)a=near[mode-2]+addr.num();else a=same[(mode-6)*256+addr.byte()];
    if(a<0||a>=len+written)fail("endereço COPY inválido");near[nearIndex]=a;nearIndex=(nearIndex+1)%4;same[a%768]=a;
    let remain=n;if(a<len){const k=Math.min(remain,len-a);out.set(source.subarray(off+a,off+a+k),total+written);a+=k;written+=k;remain-=k}
    let pos=a-len;if(remain){if(pos<0||pos>=written)fail("cópia de saída inválida");while(remain){const k=Math.min(remain,written-pos);out.copyWithin(total+written,total+pos,total+pos+k);pos+=k;written+=k;remain-=k}}}
  }}
  if(written!==size||data.left||addr.left)fail("janela incompleta");if(checksum!==null){let a=1,b=0;for(let i=total;i<total+size;i++){a=(a+out[i])%65521;b=(b+a)%65521}if(b*65536+a!==checksum)fail("Adler-32 incompatível")}
  total+=size;
 }
 if(!windows||!total)fail("sem saída");return out.slice(0,total);
}
export function apply(src,p){if(src.length>MAX||p.length>MAX)err("Arquivo muito grande");const h=String.fromCharCode(...p.subarray(0,5));if(p[0]===214&&p[1]===195&&p[2]===196)return decodeXdelta(src,p);if(h==="PATCH")return ips(src,p);if(h.startsWith("BPS1"))return bps(src,p);if(h.startsWith("UPS1"))return ups(src,p);err("Formato não suportado. Use IPS, BPS, UPS ou XDELTA.")}
