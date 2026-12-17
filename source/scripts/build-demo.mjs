// Bundle exactly the console UI and sample data. The same file works via HTTPS and file://.
import {build} from 'esbuild';
import {writeFileSync, mkdirSync, readFileSync, existsSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {resolve} from 'node:path';
const isolatedAdapters = {
  name: 'no-live-transport',
  setup(b){
    b.onLoad({filter:/[\\/]app[\\/].*\.(tsx|ts)$/}, async args=>{
      const source=await (await import('node:fs/promises')).readFile(args.path,'utf8');
      // A viewer, including when offline, must never be able to reach any management API.
      const sourceWithMarks=source.replace('{`/vendors/${mark.file}`}',()=>{
        const marks={};
        for (const file of ["f5.svg","radware.png","a10.png","netscaler.svg"]) {
          const path=resolve("public/vendors",file);
          if(existsSync(path)) marks[file]="data:image/"+(file.endsWith(".png")?"png":"svg+xml")+";base64,"+readFileSync(path).toString("base64");
        }
        return "{("+JSON.stringify(marks)+")[mark.file]}";
      });
      const contents=sourceWithMarks.replace(/\bfetch\s*\(/g, 'showBlockedRequest(');
      if(source!==contents) return {contents:"const showBlockedRequest=async()=>{throw new Error('발표 데모는 외부 통신을 지원하지 않습니다.')};\n"+contents,loader:"tsx"};
    });
  }
};
const result=await build({entryPoints:["app/show-entry.tsx"],bundle:true,platform:"browser",format:"iife",target:["chrome110","edge110","firefox115","safari16.4"],
  outdir:"dist-show",write:false,minify:true,legalComments:"inline",charset:"utf8",define:{"process.env.NODE_ENV":'"production"'},jsx:"automatic",plugins:[isolatedAdapters]});
const text=ext=>result.outputFiles.find(f=>f.path.endsWith(ext)).text.replace(/\r\n?/g,"\n");
const js=text(".js").replace(/<\/script/gi,"<\\/script");
const css=text(".css").replace(/<\/style/gi,"<\\/style");
if (/\bfetch\s*\(/.test(js) || /BEGIN (RSA |EC )?PRIVATE KEY/.test(js)) throw Error("offline bundle check failed");
const hash=createHash('sha256').update(js).digest('base64');
const html='<!doctype html><html lang="ko"><head><meta charset="utf-8">'+
  '<meta name="viewport" content="width=device-width,initial-scale=1">'+
  '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; connect-src \'none\'; script-src \'sha256-'+hash+'\'; style-src \'unsafe-inline\'; img-src data: blob:; font-src data:; media-src blob:; base-uri \'none\'; form-action \'none\'; object-src \'none\'">'+
  '<title>L4 Unify · 발표 데모</title><link rel="icon" href="data:,"><style>'+css+'</style></head><body><div id="show-app"><noscript>Chrome 또는 Edge에서 JavaScript를 허용해 주세요.</noscript></div><script>'+js+'</script></body></html>';
const out=resolve("public/demo.html");
mkdirSync("public",{recursive:true});
writeFileSync(out,html);
console.log("Standalone HTML",Buffer.byteLength(html),"bytes",out);
