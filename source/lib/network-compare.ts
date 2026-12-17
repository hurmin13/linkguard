import type { Device } from "./types";

type Network = NonNullable<NonNullable<Device["alteon"]>["network"]>;
type Domain = "interfaces" | "vlans" | "routes" | "certificates";
type Data = { rows: Record<string,string | number | undefined>[]; total: number };
type Group = { label: string; count: number };
type Side = { state: "missing" | "truncated" | "partial" | "complete"; count: number; total: number; entries: Map<string,Group> };
const fields = [
  { id:"interfaces", title:"IP 인터페이스", columns:["id","address","mask","vlan"], limit:64 },
  { id:"vlans", title:"VLAN ID", columns:["id"], limit:128 },
  { id:"routes", title:"라우팅", columns:["destination","mask","gateway","interface","metric","type"], limit:128 },
  { id:"certificates", title:"SSL 유형과 만료일", columns:["type","expires"], limit:64 },
] as const;

function label(id: Domain, values: (string | number)[]) {
  const [a,b,c,d,e,f]=values;
  switch(id) {
    case "interfaces": return "ID " + a + " · " + b + " / " + c + " · VLAN " + d;
    case "vlans": return "VLAN " + a;
    case "routes": return a + " / " + b + " · 게이트웨이 " + c + " · 인터페이스 " + d + " · 메트릭 " + e + " · 유형 " + f;
    case "certificates": return "유형 " + a + " · " + b;
  }
}

// Compare only the projected fields. Live interface and VLAN status are not settings.
function inspect(d: Device, spec: typeof fields[number]): Side {
  const net: Network | undefined=d.alteon?.network;
  const data: Data | undefined=net?.[spec.id];
  const entries=new Map<string,Group>();
  if (!data) return {state:"missing",count:0,total:0,entries};
  const { rows, total }=data;
  const count=rows.length;
  const result=(state:Side["state"]):Side=>({state,count,total,entries});
  if (count!==total || count>spec.limit ||
      (spec.id==="interfaces" && d.alteon?.interfaces && total!==d.alteon.interfaces.total))
    return result("truncated");
  const keys=new Set<number>();
  for (const row of rows) {
    const values=spec.columns.map(k=>row[k]);
    if (!values.every((v): v is string|number =>
      typeof v==="string" ? !!v.trim() : typeof v==="number" && Number.isSafeInteger(v) && v>=0))
      return result("partial");
    if (spec.id==="interfaces" || spec.id==="vlans") {
      if (typeof row.id!=="number" || keys.has(row.id)) return result("partial");
      keys.add(row.id);
    }
    // Route and expiry tuples can repeat. Keep the multiplicity but never
    // claim that matching expirations prove certificate identity.
    const key=JSON.stringify(values);
    const prior=entries.get(key);
    if (prior) prior.count++;
    else entries.set(key,{label:label(spec.id,values),count:1});
  }
  return result("complete");
}

function subtract(a: Side,b: Side) {
  const diff: Group[]=[];
  for (const [key,entry] of a.entries) {
    const count=entry.count-(b.entries.get(key)?.count ?? 0);
    if (count>0) diff.push({label:entry.label,count});
  }
  return diff.sort((x,y)=>x.label.localeCompare(y.label,"ko"));
}

function capture(d:Device,now:number) {
  const time=Date.parse(d.checkedAt || "");
  const valid=Number.isFinite(time) && time<=now;
  const stale=!valid || d.stale===true || !!d.error || d.status!=="healthy" || now-time>300_000;
  return { time:valid?time:null, stale };
}

export function compareNetwork(left:Device,right:Device,now=Date.now()) {
  if (left.id===right.id || [left,right].some(d=>
    !d.id || d.restricted || d.source!=="live" || d.vendor!=="Alteon")) return null;
  const a=capture(left,now), b=capture(right,now);
  const gap=a.time===null||b.time===null ? null : Math.abs(a.time-b.time);
  const tables=fields.map(spec=>{
    const l=inspect(left,spec), r=inspect(right,spec);
    const ready=gap!==null && l.state==="complete" && r.state==="complete";
    const leftOnly=ready ? subtract(l,r) : [];
    const rightOnly=ready ? subtract(r,l) : [];
    const verdict=!ready?"unknown":!l.total&&!r.total?"empty":
      leftOnly.length||rightOnly.length?"different":"same";
    const summary=({state,count,total}:Side)=>({state,count,total});
    return {id:spec.id,title:spec.title,left:summary(l),right:summary(r),leftOnly,rightOnly,verdict} as const;
  });
  return {left:a,right:b,gap,tables};
}
