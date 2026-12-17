"use client";

import { useEffect, useState } from "react";
import { ArrowRight, LockKeyhole, TriangleAlert } from "lucide-react";
import type { Device, Member, Service, State } from "@/lib/types";
import { f5Address, f5Plan, validF5Reason } from "@/lib/f5-control";
import "./f5-control-panel.css";

type Props = {
  state: State;
  device: Device;
  service: Service;
  member: Member;
  busy: boolean;
  onRequest: (reason: string) => void;
  onCancel: () => void;
};

function endpoint(ip: string, port?: number) {
  const host = ip?.includes(":") ? "[" + ip + "]" : ip || "주소 미확인";
  return host + (port ? ":" + port : " · 포트 미확인");
}

const admin = (n: number) => n === 1 ? "ENA" : n === 0 ? "DIS" : "미확인";

export function F5ControlPanel(props: Props) {
  const { state, device, service, member } = props;
  const plan = f5Plan(device, service, member, state.services, state.members, state.account);
  const checkedAt = Date.parse(device.checkedAt ?? "");
  const [, refresh] = useState(0);
  useEffect(() => {
    if (!plan.allowed || !Number.isFinite(checkedAt)) return;
    const timer = window.setTimeout(() => refresh(n => n + 1),
      Math.max(0, checkedAt + 300_001 - Date.now()));
    return () => window.clearTimeout(timer);
  }, [checkedAt, plan.allowed]);
  // Remount the confirmation form if any evidence from the reviewed pool
  // changes. Old acknowledgement and text cannot carry over to a new job.
  const affected = new Set(plan.affected);
  const review = JSON.stringify([
    state.account.id, state.account.role, state.preview, device.id, checkedAt, device.haRole,
    service.id, member.id, member.revision, plan.desired, plan.allowed, plan.affected,
    state.members.filter(m => affected.has(m.serviceId)).map(m =>
      [m.id, m.ip, m.port, m.f5Path, m.f5Session, m.f5State, m.blocked, m.revision]),
  ]);
  return <Review key={review} {...props} plan={plan} checkedAt={checkedAt} />;
}

function Review({
  state, device, service, member, busy, onRequest, onCancel, plan, checkedAt,
}: Props & { plan: ReturnType<typeof f5Plan>; checkedAt: number }) {
  const [reason, setReason] = useState("");
  const [ack, setAck] = useState(false);
  const { rows, expected, desired } = plan;
  const locks = [...plan.blockers];
  if (state.preview) locks.push("권한 미리보기 중에는 변경을 요청할 수 없습니다.");
  const allowed = plan.allowed && !state.preview;
  const ready = allowed && !busy && ack && validF5Reason(reason);
  const target = f5Address(member.ip);
  const sameIP = new Set(state.members.filter(m => target && f5Address(m.ip) === target)
    .map(m => m.serviceId));
  const pools = [...new Set(state.services.flatMap(s =>
    s.deviceId === device.id && s.group && s.group !== service.group && sameIP.has(s.id)
      ? [s.group] : []))].sort();
  const represented = new Set(rows.map(r => r.service.id));
  const missing = state.services.filter(s => s.deviceId === device.id &&
    plan.affected.includes(s.id) && !represented.has(s.id));
  const action = admin(desired);
  return (
    <>
      <div className="modal-body fpc-review">
        <div className="fpc-heading">
          <div>
            <small>BIG-IP · {device.name}</small>
            <strong>{device.restricted ? "조회 제한" : device.f5?.hostname || "호스트명 미확인"}</strong>
            {!device.restricted && <span>{endpoint(device.mgmtIp, device.port)}</span>}
          </div>
          <div>
            <small>Pool 멤버</small>
            <strong>{member.f5Path || member.name || "이름 미확인"}</strong>
            <span>{endpoint(member.ip, member.port)}</span>
          </div>
        </div>
        <div className="fpc-intent">
          <strong>{service.group || "Pool 미확인"}</strong>
          {admin(expected)}
          {desired >= 0 && <><ArrowRight size={16} /><b className={desired ? "fpc-on" : "fpc-off"}>{action}</b></>}
        </div>
        <p className="fpc-meta">
          세션 {member.f5Session || "미수집"} · Health {member.health || "미확인"}
          {!device.restricted && <> · HA {device.haRole || "미확인"}</>}
          <br />수집 기준 {Number.isFinite(checkedAt)
            ? new Date(checkedAt).toLocaleString("ko-KR", { timeZone: "Asia/Seoul" }) + " KST"
            : "미확인"}
          {(device.stale || device.error || device.status !== "healthy") && " · 이전 수집본"}
        </p>
        {!allowed && (
          <section className="fpc-lock" role="status">
            <strong><LockKeyhole size={15} /> 요청 잠금</strong>
            <ul>{locks.map(msg => <li key={msg}>{msg}</li>)}</ul>
            {device.f5?.control !== "pool-member-v1" &&
              <p>조회 전용 수집본에서는 영향만 확인할 수 있습니다.</p>}
          </section>
        )}
        <section className="fpc-impact">
          <h3>이 Pool을 사용하는 가상 서버 {plan.affected.length}개</h3>
          <p>멤버 하나의 세션 설정이 아래 가상 서버에 함께 적용됩니다.</p>
          {device.restricted && <p>권한 범위 안의 가상 서버와 Pool만 표시합니다.</p>}
          {plan.affected.length > 0 && (
            <ul aria-label="공유 Pool의 영향 서비스">
              {rows.map(({service: s, member: m, alternatives}) => {
                const measured = !device.restricted && !device.stale && !device.error &&
                  device.status === "healthy" && !m.blocked && alternatives >= 0 &&
                  s.f5Policy === false && m.f5Ephemeral === false;
                return (
                  <li key={m.id}>
                    <div>
                      <strong>{s.name}</strong>
                      <span>{s.protocol} {endpoint(s.vip, s.port)}</span>
                      <span>멤버 {admin(m.enabled)} · Health {m.health}</span>
                    </div>
                    <b className={measured && alternatives === 0 ? "fpc-off" : ""}>
                      정상 대체 {measured ? alternatives + "대" : "미확인"}
                    </b>
                  </li>
                );
              })}
              {missing.map(s => <li key={s.id}><strong>{s.name}</strong>멤버 매핑 미확인</li>)}
            </ul>
          )}
          {pools.length > 0 && (
            <details>
              <summary>같은 IP를 쓰는 다른 Pool {pools.length}개 · 변경 대상에서 제외</summary>
              <ul>{pools.map(pool => <li key={pool}>{pool}</li>)}</ul>
            </details>
          )}
        </section>
        <p className="fpc-risk">
          <TriangleAlert size={16} />
          <span>DIS는 신규 세션을 차단합니다. 기존 연결과 Persistence 세션은 유지될 수 있습니다.
            ENA 후에는 Health를 다시 확인하세요.</span>
        </p>
        {allowed && (
          <>
            <label>
              작업 사유 · 2~300자
              <textarea rows={2} required minLength={2} maxLength={300} value={reason} disabled={busy}
                placeholder="작업 목적과 점검 번호를 한 줄로 입력하세요."
                onChange={e => { setReason(e.target.value); setAck(false); }} />
              {reason && !validF5Reason(reason) &&
                <small role="alert">제어 문자와 줄바꿈 없이 2~300자로 작성하세요.</small>}
            </label>
            <label className="check fpc-confirm">
              <input type="checkbox" checked={ack} disabled={busy || !validF5Reason(reason)}
                onChange={e => setAck(e.target.checked)} />
              선택한 Pool 멤버의 {action} 요청과 공유 서비스 영향을 확인했습니다.
            </label>
          </>
        )}
      </div>
      <div className="modal-footer fpc-footer">
        <button type="button" className="btn" disabled={busy} onClick={onCancel}>
          {allowed ? "취소" : "닫기"}
        </button>
        <button type="button" disabled={!ready} className={"btn" + (allowed ? desired ? " primary" : " danger" : "")}
          onClick={() => {
            if (!ready) return;
            setAck(false);
            if (f5Plan(device, service, member, state.services, state.members, state.account).allowed)
              onRequest(reason.trim());
          }}>
          {busy ? "처리 중…" : allowed ? "PC에 " + action + " 요청" : "제어 잠금"}
        </button>
      </div>
    </>
  );
}
