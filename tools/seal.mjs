// Шифрует дело для публичной страницы и достаёт его обратно. Исходник дела и ключ в репозиторий не кладём.
//   node tools/seal.mjs newkey                     новый ключ
//   node tools/seal.mjs open  КЛЮЧ дело.json       достать дело из страниц
//   node tools/seal.mjs seal  КЛЮЧ дело.json       записать дело в index.html и host/index.html
import {readFileSync,writeFileSync} from 'node:fs';
import {webcrypto as wc} from 'node:crypto';
const FILES={player:new URL('../index.html',import.meta.url),host:new URL('../host/index.html',import.meta.url)};
const SLOT=/const SEALED='([A-Za-z0-9+/=]*)';/;
const ABC='ABCDEFGHJKMNPQRSTUVWXYZ23456789';
const norm=k=>String(k||'').toUpperCase().replace(/[^A-Z0-9]/g,'');
const aes=async k=>wc.subtle.importKey('raw',await wc.subtle.digest('SHA-256',new TextEncoder().encode(norm(k))),'AES-GCM',false,['encrypt','decrypt']);
async function seal(obj,key){
  const iv=wc.getRandomValues(new Uint8Array(12));
  const ct=await wc.subtle.encrypt({name:'AES-GCM',iv},await aes(key),new TextEncoder().encode(JSON.stringify(obj)));
  return Buffer.concat([iv,Buffer.from(ct)]).toString('base64');
}
async function open(b64,key){
  const raw=Buffer.from(b64,'base64');
  return JSON.parse(new TextDecoder().decode(await wc.subtle.decrypt({name:'AES-GCM',iv:raw.subarray(0,12)},await aes(key),raw.subarray(12))));
}
const [cmd,key,file]=process.argv.slice(2);
if(cmd==='newkey'){
  let s='';while(s.length<24){const b=wc.getRandomValues(new Uint8Array(1))[0];if(b<ABC.length*8)s+=ABC[b%ABC.length];}
  console.log(s.match(/.{4}/g).join('-'));
}else if(cmd==='open'&&key&&file){
  const out={};for(const n in FILES)out[n]=await open(readFileSync(FILES[n],'utf8').match(SLOT)[1],key);
  writeFileSync(file,JSON.stringify(out,null,1));console.log('дело сохранено:',file);
}else if(cmd==='seal'&&key&&file){
  if(norm(key).length<20)throw new Error('ключ слишком короткий, возьмите newkey');
  const data=JSON.parse(readFileSync(file,'utf8'));
  for(const n in FILES){const s=readFileSync(FILES[n],'utf8');if(!SLOT.test(s))throw new Error('нет места SEALED: '+n);const v=await seal(data[n],key);writeFileSync(FILES[n],s.replace(SLOT,()=>`const SEALED='${v}';`));}
  console.log('дело зашифровано');
}else{console.log('newkey | open КЛЮЧ файл | seal КЛЮЧ файл');process.exit(1);}
