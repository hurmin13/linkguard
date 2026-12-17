"use client";

import { useState } from "react";
import type { Device, State } from "@/lib/types";
import {
  f5CompareDevices, f5Diff, f5ExpiryUTC, f5NetworkTables, f5Stamp, type F5Table,
} from "@/lib/f5-network";
import "./f5-network.css";

const format = new Intl.DateTimeFormat("ko-KR", {
  dateStyle: "short", timeStyle: "medium", timeZone: "Asia/Seoul", hour12: false,
});
function Stamp({ stamp }: { stamp: ReturnType<typeof f5Stamp> }) {
  return <small className={stamp.stale ? "f5n-warn" : ""}>
    {stamp.time === null ? "수집 시각 미확인" :
      (stamp.stale ? "이전 저장본 · " : "웹 저장 · ") + format.format(stamp.time) + " KST"}
  </small>;
}
function Count({ table }: { table: F5Table }) {
  const { state, rows, total } = table;
  if (state === "missing") return <span className="f5n-warn">미수집</span>;
  if (state === "invalid") return <span className="f5n-warn">형식 확인 필요</span>;
  if (state === "truncated") return <span className="f5n-warn">일부 수집 · {rows.length}/{total}건</span>;
  if (state === "partial") return <span className="f5n-warn">{total}건 · 필드 누락 또는 경로 중복</span>;
  return <span>{total}건</span>;
}

function DetailTable({ table }: { table: F5Table }) {
  const { title, state, rows, columns, id } = table;
  const certificate = id === "certificates";
  return <details>
    <summary>{title}<Count table={table} /></summary>
    {state === "missing" && <p>이 수집본에는 해당 API 결과가 없습니다.</p>}
    {state === "invalid" && <p>행 수 또는 필드 형식이 잘못되어 표를 표시할 수 없습니다.</p>}
    {state === "truncated" && <p>전체 행을 확인할 수 없어 이 표의 구성 비교를 보류합니다.</p>}
    {state === "partial" && <p>경로나 비교 필드가 비어 있거나 같은 경로가 여러 번 나타납니다.</p>}
    {table.total === 0 && <p>수집 결과가 0건입니다.</p>}
    {!!rows.length && <div className="f5n-scroll" tabIndex={0} role="region" aria-label={title}>
      <table aria-label={title}>
        <thead><tr>
          <th scope="col">전체 경로</th>
          {columns.map(([key, label]) => <th key={key} scope="col">{label}</th>)}
          {certificate && <th scope="col">만료 시각 변환</th>}
        </tr></thead>
        <tbody>{rows.map((row, i) => <tr key={i}>
          <th scope="row">{row.fullPath?.trim() ? row.fullPath : "미확인"}</th>
          {columns.map(([key]) => <td key={key}>{row[key]?.trim() ? row[key] : "미확인"}</td>)}
          {certificate && <td>{f5ExpiryUTC(row.expirationDate) ?? "변환 보류"}</td>}
        </tr>)}</tbody>
      </table>
    </div>}
    {certificate && !!rows.length && <p>만료 시각이 Unix 초 단위로 확인되는 경우에만 UTC로 표시합니다.</p>}
  </details>;
}

export function F5NetworkDetails({ device, preview = false }: { device: Device; preview?: boolean }) {
  const tables = f5NetworkTables(device, preview);
  if (!tables.length) return null;
  return <section className="f5n" aria-label="BIG-IP 네트워크와 인증서">
    <div className="f5n-head">
      <h3>네트워크와 SSL 인증서</h3>
      <Stamp stamp={f5Stamp(device)} />
    </div>
    {tables.every(t => t.state === "missing") &&
      <p>네트워크와 인증서를 수집하지 않은 저장본입니다. 항목별 데이터가 있는 수집본에서 확인할 수 있습니다.</p>}
    {tables.map(t => <DetailTable key={t.id} table={t} />)}
  </section>;
}

const verdict = {
  unknown: "비교 보류", empty: "양쪽 모두 0건", same: "수집 필드 일치", different: "차이 있음",
};

export function F5NetworkCompare({ state }: { state: State }) {
  const [selection, select] = useState(["", ""]);
  const devices = f5CompareDevices(state);
  if (!devices.length) return null;
  const a = devices.find(d => d.id === selection[0]) || devices[0];
  const b = devices.find(d => d.id === selection[1] && d.id !== a.id) ||
    devices.find(d => d.id !== a.id);
  if (!b) return <section className="f5n" aria-label="BIG-IP 네트워크 비교">
    <div className="f5n-head"><h3>BIG-IP 네트워크와 SSL 인증서 비교</h3></div>
    <p>비교할 BIG-IP 테넌트 두 대가 필요합니다. 장비 필터와 조회 권한을 확인하세요.</p>
  </section>;
  const diff = f5Diff(a, b);
  if (!diff) return null;
  const pair = [a, b];
  return <section className="f5n" aria-label="BIG-IP 네트워크 비교">
    <div className="f5n-head">
      <h3>BIG-IP 네트워크와 SSL 인증서 비교</h3>
      {diff.gap !== null && <small>저장 시각 차이 {Math.round(diff.gap / 1000).toLocaleString("ko-KR")}초</small>}
    </div>
    <div className="f5n-pair">
      {pair.map((device, i) => <label key={i}>
        {i === 0 ? "기준 테넌트" : "비교 테넌트"}
        <select value={device.id} onChange={e => {
          const id = e.target.value;
          const other = id === pair[1 - i].id ? device.id : pair[1 - i].id;
          select(i === 0 ? [id, other] : [other, id]);
        }}>
          {devices.map(d => <option key={d.id} value={d.id}>{d.f5?.hostname || d.name} · {d.mgmtIp}</option>)}
        </select>
        <Stamp stamp={i === 0 ? diff.left : diff.right} />
      </label>)}
    </div>
    <p>저장본에서 전체 경로가 같은 항목의 필드를 비교합니다. 행이나 필드가 누락된 표는 비교하지 않습니다.</p>
    <div className="f5n-scroll" role="region" aria-label="BIG-IP 항목별 비교 결과" tabIndex={0}>
      <table>
        <thead><tr><th scope="col">비교 항목</th><th scope="col">기준</th>
          <th scope="col">비교</th><th scope="col">판정</th></tr></thead>
        <tbody>{diff.tables.map(t => <tr key={t.id}>
          <th scope="row">{t.title}</th>
          <td><Count table={t.left} /></td><td><Count table={t.right} /></td>
          <td className={t.verdict === "unknown" ? "f5n-warn" : t.changes.length ? "f5n-diff" : ""}>
            {verdict[t.verdict]}{t.changes.length > 0 && " · " + t.changes.length + "건"}
          </td>
        </tr>)}</tbody>
      </table>
    </div>
    {diff.tables.filter(t => t.changes.length).map(t =>
      <details key={JSON.stringify([a.id, b.id, t.id])}>
        <summary>{t.title} 차이 보기<span>{t.changes.length}건</span></summary>
        <div className="f5n-scroll" role="region" aria-label={t.title + " 차이"} tabIndex={0}>
          <table>
            <thead><tr><th scope="col">전체 경로</th><th scope="col">필드</th>
              <th scope="col">기준</th><th scope="col">비교</th></tr></thead>
            <tbody>{t.changes.map((entry, i) => <tr key={i}>
              <th scope="row">{entry.path}</th><td>{entry.field}</td>
              <td>{entry.left}</td><td>{entry.right}</td>
            </tr>)}</tbody>
          </table>
        </div>
      </details>)}
    <p>인증서는 경로와 만료 시각 원문만 비교합니다. 인증서 자체의 동일 여부는 확인할 수 없습니다.</p>
  </section>;
}
