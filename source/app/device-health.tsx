import { Cpu, MemoryStick, PlugZap, Thermometer } from "lucide-react";
import { deviceHealth } from "../lib/device-health";
import type { Device } from "../lib/types";
import "./device-health.css";

const power = {ok:"정상", fault:"이상", absent:"미장착", unknown:"미확인"};
const thermal = {ok:"정상", warning:"주의", critical:"위험", unknown:"판정 없음"};
const labels = {demo:"데모 예시", previous:"이전 수집본", live:"실장비 수집본", missing:"미수집"};
const number = new Intl.NumberFormat("ko-KR", {maximumFractionDigits:2});
const empty = <strong className="dh-empty">미수집</strong>;

function Usage({cpu, title, value}: {cpu?:boolean; title:string; value:number|null}) {
  const Icon = cpu ? Cpu : MemoryStick;
  return <div className="dh-card">
    <div className="dh-caption"><Icon size={17} aria-hidden />{title}</div>
    {value == null ? empty : <>
      <strong>{number.format(value)}<small>%</small></strong>
      <div className="dh-track" aria-hidden><i style={{width:value + "%", background:cpu?"var(--blue)":"var(--green)"}} /></div>
    </>}
  </div>;
}

export function DeviceHealth({device:d, stamp}: {device:Device; stamp:string}) {
  const h = deviceHealth(d);
  if (!h) return null;
  const { supplies, temperatures, peak, tenant } = h;
  const ok = supplies.filter(s => s.status === "ok").length;
  const missing = tenant ? <strong className="dh-empty">섀시 확인 필요</strong> : empty;
  const mp = h.source !== "demo" && d.vendor === "Alteon" && d.alteon;
  const caution = temperatures.filter(t => t.status === "critical" || t.status === "warning");
  return <section className="device-health" aria-label="자원 및 하드웨어">
    <div className="dh-head">
      <h4>자원 및 하드웨어</h4>
      <span data-source={h.source}>{labels[h.source]}{h.source !== "missing" && stamp && " · " + stamp}</span>
    </div>
    {h.source === "previous" && <p className="dh-warn">{d.error || d.status === "offline" ? "최근 수집에 실패했습니다." : "마지막 수집 후 갱신되지 않았습니다."} 현재 상태와 다를 수 있습니다.</p>}
    <div className="dh-grid">
      <Usage cpu title={mp ? "MP CPU (4초)" : tenant ? "테넌트 CPU (5초)" : "CPU 사용률"} value={h.cpu} />
      <Usage title={mp && d.alteon?.memory != null ? "MP 메모리 사용률" : tenant ? "테넌트 메모리" : "메모리 사용률"} value={h.memory} />
      <div className="dh-card">
        <div className="dh-caption"><PlugZap size={17} aria-hidden />전원 공급 장치 (PSU)</div>
        {supplies.length ? <>
          <strong>{ok} / {supplies.length}<small> 정상</small></strong>
          <div className="dh-slots">{supplies.map(s => <span key={s.name} data-reading={s.status}>{s.name} {power[s.status]}</span>)}</div>
        </> : missing}
      </div>
      <div className="dh-card">
        <div className="dh-caption"><Thermometer size={17} aria-hidden />최고 온도</div>
        {peak ? <>
          <strong>{number.format(peak.celsius)}<small> °C</small></strong>
          <div className="dh-slots"><span data-reading={peak.status}>{peak.name} · {thermal[peak.status ?? "unknown"]}</span>
          {caution.filter(t => t !== peak).map(t => <span key={t.name} data-reading={t.status}>{t.name} {thermal[t.status!]}</span>)}</div>
        </> : missing}
      </div>
    </div>
    {temperatures.length > 1 && <details className="dh-sensors">
      <summary>센서별 온도 {temperatures.length}개</summary>
      {temperatures.map(t => <div key={t.name}><span>{t.name}</span>
        <span>{number.format(t.celsius)} °C</span><span data-reading={t.status}>{thermal[t.status ?? "unknown"]}</span>
      </div>)}
    </details>}
    {tenant && <p>전원과 온도는 F5OS 섀시 정보가 필요합니다. 현재 BIG-IP 테넌트 수집본에는 포함되지 않습니다.</p>}
  </section>;
}
