import type { Device } from "@/lib/types";
import { compareNetwork } from "@/lib/network-compare";
import "./alteon-diff.css";

type Comparison=NonNullable<ReturnType<typeof compareNetwork>>;
type Side=Comparison["tables"][number]["left"];
const dateFmt=new Intl.DateTimeFormat("ko-KR",{
  timeZone:"Asia/Seoul",dateStyle:"short",timeStyle:"medium",hour12:false,
});

function Coverage({side}:{side:Side}) {
  if (side.state==="missing") return <span className="nd-warn">표 미수집</span>;
  if (side.state==="truncated") return <span className="nd-warn">
    {side.count===side.total?"행 수 확인 필요":side.count+" / "+side.total+"건만 표시"}</span>;
  if (side.state==="partial") return <span className="nd-warn">필드 누락 또는 ID 중복</span>;
  return <span>{side.total}건</span>;
}

function Header({device,stamp}:{device:Device; stamp:Comparison["left"]}) {
  return <th scope="col">
    {device.name}
    <small className={stamp.stale?"nd-warn":""}>
      {stamp.time===null?"저장 시각 확인 필요":(stamp.stale?"이전 저장본 · ":"웹 저장 · ")+dateFmt.format(stamp.time)}
    </small>
  </th>;
}

function Entries({device,values}:{device:Device; values:Comparison["tables"][number]["leftOnly"]}) {
  const count=values.reduce((n,v)=>n+v.count,0);
  return <div>
    <strong>{device.name}에만 있는 항목 {count}건</strong>
    {count>0 && <ul>{values.map((entry,i)=>
      <li key={i}>{entry.label}{entry.count>1 && " × "+entry.count}</li>)}</ul>}
  </div>;
}

export function AlteonDiff({left,right}:{left:Device;right:Device}) {
  const diff=compareNetwork(left,right);
  if (!diff) return null;
  const seconds=diff.gap===null?null:Math.round(diff.gap/1000);
  const label={unknown:"비교 보류",empty:"양쪽 모두 0건",same:"확인 필드 일치",different:"항목 차이"};
  return <section className="nd-compare" aria-label="Alteon 네트워크와 인증서 비교">
    <div className="nd-heading">
      <h3>네트워크와 SSL 인증서 비교</h3>
      <span>{seconds===null?"저장 시각 미확인":
        "웹 저장 시각 차이 "+(seconds>=60?Math.floor(seconds/60)+"분 ":"")+seconds%60+"초"}</span>
    </div>
    <p>각 장비의 마지막 웹 저장본을 비교합니다. 장비 용도에 따라 값이 다를 수 있으며 HA 페어 여부는 별도로 확인하세요.</p>
    <div className="nd-scroll" role="region" aria-label="네트워크 비교 결과" tabIndex={0}>
      <table>
        <thead><tr><th scope="col">비교 항목</th>
          <Header device={left} stamp={diff.left}/><Header device={right} stamp={diff.right}/>
          <th scope="col">결과</th></tr></thead>
        <tbody>{diff.tables.map(row=><tr key={row.id}>
          <th scope="row">{row.title}</th>
          <td><Coverage side={row.left}/></td><td><Coverage side={row.right}/></td>
          <td className={row.verdict==="unknown"?"nd-warn":row.verdict==="different"?"nd-change":""}>
            {label[row.verdict]}
          </td>
        </tr>)}</tbody>
      </table>
    </div>
    {diff.tables.filter(t=>t.verdict==="different").map(row=>
      <details key={JSON.stringify([left.id,right.id,row.id])}>
        <summary>{row.title} 차이 보기</summary>
        <div className="nd-sides">
          <Entries device={left} values={row.leftOnly}/><Entries device={right} values={row.rightOnly}/>
        </div>
      </details>)}
    <p>IP 인터페이스는 ID·주소·마스크·VLAN으로, VLAN은 ID로 비교합니다. 링크와 운영 상태는 제외합니다.
      인증서는 유형과 만료일만 비교하므로 같은 인증서인지 판별할 수 없습니다.</p>
  </section>;
}
