// Compare native WASM decoder to the installed xdelta3 CLI with non-game data.
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {execFileSync} from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
const require=createRequire(import.meta.url), create=require('./vendor/hp-xdelta3.cjs');
const mod=await create(), dir=fs.mkdtempSync(path.join(os.tmpdir(),'hp-xdelta-'));
const src=Buffer.alloc(1024*1024), target=Buffer.alloc(1024*1024+113);
for(let i=0;i<src.length;i++)src[i]=(i*37+(i>>>8))&255;
src.copy(target);for(let i=8192;i<80000;i++)target[i]=(i%17===0)?5:7;
for(let i=src.length;i<target.length;i++)target[i]=i%13;
const sf=path.join(dir,'base.bin'),tf=path.join(dir,'target.bin');fs.writeFileSync(sf,src);fs.writeFileSync(tf,target);
const decode=(patch)=>{
 let s=mod._malloc(src.length),p=mod._malloc(patch.length),o=mod._malloc(target.length);
 try{assert(s&&p&&o);mod.HEAPU8.set(src,s);mod.HEAPU8.set(patch,p);
 const n=mod._hp_decode(s,src.length,p,patch.length,o,target.length);
 assert.equal(n,target.length);assert.deepEqual(Buffer.from(mod.HEAPU8.slice(o,o+n)),target);
 }finally{mod._free(s);mod._free(p);mod._free(o)}
};
try {
 for(const codec of ['none','lzma','djw','fgk']){
   const pf=path.join(dir,codec+'.vcdiff');
   execFileSync(process.env.HP_XDELTA_CLI || 'xdelta3',['-e','-S',codec,'-s',sf,tf,pf],{stdio:'pipe'});
   decode(fs.readFileSync(pf));console.log('Native XDelta '+codec+': OK');
 }
} finally {fs.rmSync(dir,{recursive:true,force:true})}
