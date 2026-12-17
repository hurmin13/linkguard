"use client";

import { useState, type ReactNode } from "react";
import { Activity, ArrowUpRight, Cable, Download, GitCompare, Network, Server } from "lucide-react";
import type { Device, Service, State } from "@/lib/types";
import { analyseAlteon, compareAlteon } from "@/lib/alteon-insights";
import "./alteon-panel.css";
import { AlteonDiff } from "./alteon-diff";
import { LabFlag } from "./collection-status";

type Props = {
  page: string;
  state: State;
  openDevice: (d: Device) => void;
  openService: (s: Service) => void;
  goMap: (s: Service) => void;
  connect: () => void;
};
type Row = ReturnType<typeof analyseAlteon>[number];
type Actions = Pick<Props, "openDevice" | "openService" | "goMap">;
const fmt = new Intl.DateTimeFormat("ko-KR", {
  timeZone: "Asia/Seoul", dateStyle: "short", timeStyle: "medium", hour12: false,
});
const at = (d: Device) => d.checkedAt && Number.isFinite(Date.parse(d.checkedAt))
  ? fmt.format(new Date(d.checkedAt)) : "저장 시각 미확인";
const status = (r: Row) => r.device.error ? "최근 수집 실패" : r.stale ? "이전 저장본" : "웹 저장";
const role = (d: Device) => d.alteon && d.haRole || "미확인";
const endpoint = (s: Pick<Service, "vip" | "port" | "protocol">) =>
  (s.vip.includes(":") ? "[" + s.vip + "]" : s.vip || "미확인") +
  ":" + (s.port || "—") + " · " + (s.protocol || "—");
const links = (x?: {down: number; total: number}) => x?.total ? x.down + "/" + x.total : "—";
const number = (n?: number | null) => n == null ? "—" : n.toLocaleString("ko-KR");
const percent = (n?: number | null) => n == null ? "—" : number(n) + "%";

function Saved({ row }: {row: Row}) {
  return <small className="al-saved"><span className={row.stale || row.device.error ? "al-warn" : ""}>
    {status(row)}</span> · {at(row.device)}</small>;
}

function DeviceName({ row, open }: {row: Row; open: Actions["openDevice"]}) {
  return <div>
    <button type="button" className="al-jump" onClick={() => open(row.device)}>
      {row.device.name} <ArrowUpRight size={14} />
    </button>
    <Saved row={row} />
    <LabFlag device={row.device}/>
  </div>;
}

function Paged<T>({ items, render }: {items: T[]; render: (visible: T[]) => ReactNode}) {
  const [offset, setOffset] = useState(0);
  const pageSize = 4;
  const start = offset >= items.length ? 0 : offset;
  return <>
    {render(items.slice(start, start + pageSize))}
    {items.length > pageSize && <div className="al-pager">
      <button type="button" disabled={!start} onClick={() => setOffset(start - pageSize)}>이전</button>
      <span aria-live="polite">{start + 1}–{Math.min(start + pageSize, items.length)} / {items.length}</span>
      <button type="button" disabled={start + pageSize >= items.length} onClick={() => setOffset(start + pageSize)}>다음</button>
    </div>}
  </>;
}

function Summary({rows, devices, openDevice, goMap}: {rows: Row[]; devices: boolean; openDevice: Actions["openDevice"]; goMap: Actions["goMap"]}) {
  return <Paged items={rows} render={visible => visible.map(row => {
    const d = row.device, f = d.alteon;
    const first = row.services.find(item=>item.enabledFailed>0) || row.services[0];
    const down = !!(f?.ports?.down || f?.interfaces?.down);
    return <div key={d.id} className="al-line">
      <div>
        <DeviceName row={row} open={openDevice} />
        {f?.network?.interfaces && first && <button type="button" className="al-jump al-path-link"
          onClick={()=>goMap(first.service)}><Network size={14}/>서비스 경로 진단</button>}
      </div>
      {devices ? <>
        <div><strong>{f?.hostname || "호스트명 미확인"}</strong><small>{d.mgmtIp} · {f?.model || d.model || "—"}</small></div>
        <div><strong>HA {role(d)}</strong><small>{row.haReason}</small></div>
        <div className={down ? "al-warn" : ""}>포트 down {links(f?.ports)}<small>IP 인터페이스 down {links(f?.interfaces)}</small></div>
      </> : <>
        <div><strong>HA {role(d)}</strong><small>서비스 {row.services.length}개</small></div>
        <div><strong className={row.enabledFailed ? "al-bad" : ""}>그룹 ENA 중 실패 {row.enabledFailed}건</strong>
          <small>Health 미확인 {row.unknown}건</small></div>
        <div><strong className={row.noHealthy ? "al-bad" : ""}>전체 멤버 down {row.noHealthy}개 서비스</strong>
          <small className={down ? "al-warn" : ""}>포트 down {links(f?.ports)} · IP 인터페이스 {links(f?.interfaces)}</small></div>
      </>}
    </div>;
  })} />;
}

function Diagnosis({rows, openService, goMap}: {rows: Row[]} & Pick<Actions,"openService"|"goMap">) {
  const cases = rows.flatMap(row => row.services
    .filter(s => s.enabledFailed || s.unknown || !s.members.length || !s.service.group ||
      s.members.some(m => m.enabled === -1))
    .map(s => ({row, ...s})))
    .sort((a,b) => b.enabledFailed - a.enabledFailed || b.unknown - a.unknown);
  if (!cases.length) return <p className="al-empty">{rows.some(row => row.services.length)
    ? "저장된 서비스에서 그룹 ENA 상태의 Health 실패나 미확인 항목을 찾지 못했습니다."
    : "웹 저장본에 서비스가 없습니다."}</p>;
  return <Paged items={cases} render={visible => visible.map(({row, service, members, enabledFailed, unknown, risk}) => {
    const adminUnknown = members.filter(m => m.enabled === -1).length;
    const reasons = [enabledFailed && "ENA 중 실패 " + enabledFailed + "건",
      unknown && "Health 미확인 " + unknown + "건", adminUnknown && "관리 미확인 " + adminUnknown + "건",
      !service.group && "그룹 미확인", !members.length && "멤버 매핑 없음"].filter(Boolean);
    return <div className="al-line al-diag" key={service.id}>
      <div><strong>{row.device.name}</strong><Saved row={row} /></div>
      <div><button type="button" className="al-jump" onClick={() => openService(service)}>
        {endpoint(service)} <ArrowUpRight size={14} /></button><small>{service.name} · 그룹 {service.group || "—"}</small></div>
      <div><strong className={enabledFailed ? "al-bad" : "al-warn"}>{reasons.join(" · ")}</strong>
        {risk && !reasons.includes(risk) && <small>{risk}</small>}</div>
      <button type="button" className="btn compact" onClick={() => goMap(service)}><Network size={15} /> 서비스 맵</button>
    </div>;
  })} />;
}

function Policy({list, open}: {list: Service[]; open: Actions["openService"]}) {
  if (!list.length) return <span className="al-muted">해당 서비스 없음</span>;
  const content = list.map(s =>
    <button key={s.id} type="button" className="al-policy" onClick={() => open(s)}>
      <strong>{s.group || "그룹 미확인"} <ArrowUpRight size={13} /></strong>
      <small>{s.algorithm || "—"} · {s.persistence || "—"} · {s.snat || "—"}</small>
    </button>);
  return list.length === 1 ? content : <details><summary>동일 키 {list.length}건</summary>{content}</details>;
}

function Compare({rows, open}: {rows: Row[]; open: Actions["openService"]}) {
  const [first, setFirst] = useState(""), [second, setSecond] = useState("");
  const [diffOnly, setDiffOnly] = useState(true);
  if (rows.length < 2) return <p className="al-empty">비교하려면 Alteon 두 대 이상의 웹 수집본이 필요합니다.</p>;
  const left = rows.find(r => r.device.id === first) || rows[0];
  const right = rows.find(r => r !== left && r.device.id === second) || rows.find(r => r !== left)!;
  const comparisons = compareAlteon(left, right);
  const changed = comparisons.filter(c => c.status !== "same");
  const filtered = diffOnly && changed.length ? changed : comparisons;
  const head = (r: Row, other: Row, set: (id:string)=>void, label:string) => <div>
    {rows.length > 2 ? <select aria-label={label} value={r.device.id} onChange={e=>set(e.target.value)}>
      {rows.map(x => <option key={x.device.id} disabled={x===other} value={x.device.id}>{x.device.name}</option>)}
    </select> : <strong>{r.device.name}</strong>}
    <Saved row={r} />
  </div>;
  const names = {same:"확인 필드 일치", changed:"설정 차이", left:"왼쪽에만 있음", right:"오른쪽에만 있음", ambiguous:"판정 보류"};
  return <>
    <div className="al-tools">
      <span>비교 키 {comparisons.length}개 · 차이 또는 판정 보류 {changed.length}개</span>
      <span>그룹 · 분산 방식 · 지속성 · SNAT · Real IP와 포트</span>
      {!!changed.length && <label><input type="checkbox" checked={diffOnly} onChange={e=>setDiffOnly(e.target.checked)} /> 확인 필드 일치 숨기기</label>}
    </div>
    <Paged key={JSON.stringify([left.device.id,right.device.id,diffOnly])} items={filtered} render={visible =>
      <div className="table-scroll" role="region" aria-label="Alteon 장비별 서비스 비교" tabIndex={0}>
        <table className="al-diff">
          <thead><tr><th>VIP · 포트 · 프로토콜</th><th>{head(left,right,setFirst,"왼쪽 장비")}</th>
            <th>{head(right,left,setSecond,"오른쪽 장비")}</th><th>비교 결과</th></tr></thead>
          <tbody>{visible.map((c,i)=><tr key={i}>
            <td>{endpoint(c)}</td>
            <td><Policy list={c.left} open={open} /></td>
            <td><Policy list={c.right} open={open} /></td>
            <td><strong className={c.status !== "same" ? "al-warn" : ""}>{names[c.status]}</strong>
              {!!c.changes.length && <small>{c.changes.join(" · ")}</small>}
              {!!c.unavailable.length && <small>미확인 {c.unavailable.join(" · ")}</small>}
            </td>
          </tr>)}</tbody>
        </table>
        {!visible.length && <p className="al-empty">두 저장본에 비교할 서비스가 없습니다.</p>}
    </div>} />
    <AlteonDiff left={left.device} right={right.device} />
  </>;
}

function health(r: Row) {
  return r.services.reduce((counts,s) => ({up: counts.up + s.up, down: counts.down + s.down}), {up: 0,down: 0});
}
function csv(rows: Row[]) {
  const cells: unknown[][] = [["장비","관리 IP","저장 시각(KST)","수집 상태","HA 역할","판정 근거","Switch HA","VRRP HA","VRRP 라우터",
    "MP CPU(%)","MP 메모리(%)","SLB 세션","CPS","물리 포트 down","물리 포트 전체","IP 인터페이스 down","IP 인터페이스 전체",
    "서비스","Health up","Health down","Health 미확인","그룹 ENA 중 실패"]];
  for (const r of rows) {
    const d = r.device, f = d.alteon, h = health(r);
    cells.push([d.name,d.mgmtIp,at(d),status(r),role(d),r.haReason,f?.switchState,f?.vrrpState,
      f?.vrrp.map(v=>v.index + " " + v.state).join(" / "), f ? d.cpu : null,f?.memory,f?.sessions,f?.cps,
      f?.ports?.down,f?.ports?.total,f?.interfaces?.down,f?.interfaces?.total,r.services.length,h.up,h.down,r.unknown,r.enabledFailed]);
  }
  const quote = (v:unknown) => {
    const raw = String(v ?? "").replace(/[\t\r\n]/g, " ");
    const safe = /^[\s\u200b\u200e\u200f]*[=+@\-＝＋＠－]/u.test(raw) ? "'" + raw : raw;
    return '"' + safe.replaceAll('"','""') + '"';
  };
  const text = "\ufeff" + cells.map(row => row.map(quote).join(",")).join("\r\n");
  const url = URL.createObjectURL(new Blob([text],{type:"text/csv;charset=utf-8"}));
  const a = document.createElement("a");
  a.href = url;
  a.download = "L4-Unify-Alteon.csv";
  a.click();
  setTimeout(()=>URL.revokeObjectURL(url),1500);
}

function Report({rows, open}: {rows: Row[]; open: Actions["openDevice"]}) {
  return <Paged items={rows} render={visible=>visible.map(row=>{
    const d=row.device, f=d.alteon, h=health(row);
    return <div key={d.id} className="al-line al-report">
      <DeviceName row={row} open={open} />
      <div><strong>HA {role(d)}</strong><small>VRRP {f?.vrrpState || "—"} · 라우터 {f ? f.vrrp.length : "—"}개</small></div>
      <div>MP 메모리 {percent(f?.memory)}<small>세션 {number(f?.sessions)} · CPS {number(f?.cps)}</small></div>
      <div>포트 down {links(f?.ports)}<small>IP 인터페이스 down {links(f?.interfaces)}</small></div>
      <div>up {h.up} · down {h.down}<small>미확인 {row.unknown} · ENA 중 실패 {row.enabledFailed}</small></div>
    </div>;
  })} />;
}

export function AlteonPanel(props: Props) {
  const {page,state,connect,openDevice,openService,goMap}=props;
  const pages = {
    dashboard: [Activity,"Alteon 서비스 상태"],
    devices: [Server,"Alteon HA 및 링크"],
    services: [Network,"Alteon 확인이 필요한 서비스"],
    config: [GitCompare,"Alteon 장비 간 서비스 비교"],
    report: [Activity,"Alteon 운영 지표"],
  } as const;
  if (!Object.hasOwn(pages,page)) return null;
  const eligible=state.devices.filter(d=>d.vendor==="Alteon" && d.source!=="demo" && !d.restricted);
  if (!eligible.length) return null;
  const rows=analyseAlteon(state);
  const [Icon,title]=pages[page as keyof typeof pages];
  const owner=state.account.role==="owner" && !state.preview;
  const missing=eligible.length-rows.length;
  return <section className="panel al-panel" aria-label={title}>
    <div className="al-head">
      <h2><Icon size={18} />{title}</h2>
      <span>{rows.length}대 웹 저장본{missing>0 && " · 미수집 "+missing+"대"}</span>
      {page==="report" && !!rows.length && <button type="button" className="btn compact" onClick={()=>csv(rows)}><Download size={15} /> Alteon CSV</button>}
      {owner && (page==="dashboard" || missing>0 || rows.some(r=>r.stale)) &&
        <button type="button" className="btn compact" onClick={connect}><Cable size={15} />장비 연결</button>}
    </div>
    {!rows.length ? <p className="al-empty">웹 저장본이 없습니다. 관리 PC에서 웹 연결을 선택한 뒤 Alteon을 수집하세요.</p>
    : page==="services" ? <Diagnosis rows={rows} openService={openService} goMap={goMap} />
    : page==="config" ? <Compare rows={rows} open={openService} />
    : page==="report" ? <Report rows={rows} open={openDevice} />
    : <Summary rows={rows} devices={page==="devices"} openDevice={openDevice} goMap={goMap} />}
  </section>;
}
