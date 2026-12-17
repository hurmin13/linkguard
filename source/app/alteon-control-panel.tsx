"use client";

import { useEffect, useState } from "react";
import { ArrowRight, LockKeyhole, TriangleAlert } from "lucide-react";
import { controlPlan } from "@/lib/alteon-control";
import type { Device, Member, Service, State } from "@/lib/types";
import "./alteon-control-panel.css";

type Scope = "group" | "real";
type Props = {
  state: State;
  device: Device;
  service: Service;
  member: Member;
  busy: boolean;
  onRequest: (scope: Scope, reason: string) => void;
  onCancel: () => void;
};

function admin(value: number) {
  return value === 1 ? "ENA" : value === 0 ? "DIS" : "미확인";
}

function fact(value?: string) {
  return value && !/^(?:unknown|n\/a|-|—)$/i.test(value) ? value : "미확인";
}

function endpoint(address: string, port?: number) {
  const host = address?.includes(":") ? `[${address}]` : address || "주소 미확인";
  return host + (port && port > 0 ? `:${port}` : " · 포트 미확인");
}

export function AlteonControlPanel({
  state, device, service, member, busy, onRequest, onCancel,
}: Props) {
  const [scope, setScope] = useState<Scope>("group");
  const [reason, setReason] = useState("");
  const [ack, setAck] = useState("");
  const { account } = state;
  const plan = controlPlan(device, service, member, state.services, state.members, scope, account);
  const { rows, desired, expected } = plan;
  const seen = new Set(rows.map(r => r.service.id));
  const unmapped = state.services.filter(s => s.deviceId === device.id &&
    !seen.has(s.id) && plan.affected.includes(s.id));
  const checkedAt = Date.parse(device.checkedAt || "");
  const [, refresh] = useState(0);
  useEffect(() => {
    if (!plan.allowed || !Number.isFinite(checkedAt)) return;
    // Re-evaluate even if the dialog stays open past the five-minute collection window.
    const timer = window.setTimeout(() => {
      setAck("");
      refresh(n => n + 1);
    }, Math.max(0, checkedAt + 300_001 - new Date().getTime()));
    return () => window.clearTimeout(timer);
  }, [checkedAt, plan.allowed]);
  const known = (expected === 1 && desired === 0) || (expected === 0 && desired === 1);
  const locks = new Set(plan.blockers);
  if (state.preview) locks.add("권한 미리보기에서는 실장비에 요청할 수 없습니다.");
  if (!known) locks.add("선택한 범위의 운영 상태를 먼저 수집해 주세요.");
  if (!rows.length) locks.add("영향을 받는 서비스가 확인되지 않았습니다.");
  const allowed = plan.allowed && !locks.size;
  const action = known ? admin(desired) : "변경";
  const scopeName = scope === "group" ? "선택 그룹" : "서버 전체";
  const role = { owner: "총괄 관리자", operator: "운영자", viewer: "조회자" }[account.role];
  // Acknowledgement belongs to one reviewed snapshot, target and operation.
  const review = JSON.stringify([
    account.id, device.id, checkedAt, device.haRole, service.id, member.id,
    scope, expected, desired, allowed, plan.affected,
    rows.map(({service: s, member: m, alternatives}) => [
      s.id, s.group, s.vip, s.port, m.id, m.ip, m.port, m.revision, m.health, alternatives,
    ]),
  ]);
  const clean = reason.trim();
  const validReason = !/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(reason);
  const ready = allowed && !busy && ack === review && validReason && clean.length >= 2 && clean.length <= 300;
  return (
    <>
      <div className="modal-body alc-review">
        <div className="alc-target">
          <div>
            <small>장비 · {device.name}</small>
            <strong>{device.restricted ? "조회 제한" : device.alteon?.hostname || "호스트명 미확인"}</strong>
            {!device.restricted && <span>{endpoint(device.mgmtIp, device.port)}</span>}
          </div>
          <div>
            <small>Real Server · 그룹 {service.group || "미확인"}</small>
            <strong>{member.name || "서버명 미확인"}</strong>
            <span>{endpoint(member.ip, member.port)}</span>
          </div>
        </div>

        <div className="alc-scope" role="group" aria-label="변경 범위">
          {(["group", "real"] as const).map(value => (
            <button key={value} type="button" disabled={busy} aria-pressed={scope === value}
              onClick={() => { setScope(value); setAck(""); }}>
              {value === "group" ? "이 그룹에서만" : "서버 전체"}
            </button>
          ))}
        </div>
        <div className="alc-intent" aria-live="polite">
          <strong>{scopeName} 운영 상태</strong>
          <span>{admin(expected)}</span>
          {known && <><ArrowRight size={16} /><b className={desired ? "alc-ena" : "alc-dis"}>{action}</b></>}
        </div>
        <p className="alc-facts">
          그룹 관리 {admin(member.enabled)} · 서버 운영 {fact(member.operReal)} ·
          서버 후보 설정 {fact(member.realAdmin)}<br />
          그룹 동작 {fact(member.groupRuntime)} · 서비스 Health {fact(member.health)}
          {!device.restricted && <> · HA {fact(device.haRole)}</>}
          <br />수집 기준 {Number.isFinite(checkedAt)
            ? new Date(checkedAt).toLocaleString("ko-KR", {timeZone: "Asia/Seoul"}) + " KST"
            : "미확인"}
        </p>

        {!allowed && (
          <section className="alc-lock" role="status">
            <strong><LockKeyhole size={15} /> 요청 잠금 · {role}</strong>
            <ul>
              {[...locks].map(lock => <li key={lock}>{lock}</li>)}
              {!locks.size && <li>현재 계정 또는 장비의 제어 권한을 확인해 주세요.</li>}
            </ul>
            {!device.restricted && device.alteon?.control !== "approved-v1" &&
              <small>현재는 영향 범위만 볼 수 있습니다. 장비 연결에서 도우미 2.4와 승인 절차를 확인하세요.</small>}
          </section>
        )}

        <section className="alc-impact">
          <h3>확인된 영향 서비스 {seen.size + unmapped.length}개</h3>
          <p>{scope === "group"
            ? "이 그룹을 공유하는 서비스에 영향을 줄 수 있습니다."
            : "이 장비에서 해당 서버를 사용하는 모든 그룹과 포트가 대상입니다."}</p>
          {device.restricted && <p>권한 범위 밖의 서비스는 목록과 집계에서 제외됩니다.</p>}
          {(!!rows.length || !!unmapped.length) && (
            <ul aria-label="서비스별 영향과 대체 서버">
              {rows.map(({ service: s, member: m, alternatives }) => (
                <li key={m.id}>
                  <div>
                    <strong>{s.name}</strong>
                    <span>{s.protocol} {endpoint(s.vip, s.port)} → {endpoint(m.ip, m.port)}</span>
                    <span>그룹 {fact(s.group)} · 관리 {admin(m.enabled)} · Health {fact(m.health)}</span>
                  </div>
                  <b className={alternatives === 0 ? "alc-dis" : ""}>
                    정상 대체 {alternatives >= 0 ? `${alternatives}대` : "미확인"}
                  </b>
                </li>
              ))}
              {unmapped.map(s => (
                <li key={s.id}>
                  <div><strong>{s.name}</strong><span>{s.protocol} {endpoint(s.vip, s.port)}</span></div>
                  <b className="alc-dis">서버 매핑 미확인</b>
                </li>
              ))}
            </ul>
          )}
        </section>

        <p className="alc-risk">
          <TriangleAlert size={16} />
          <span>DIS 시 기존 연결이 끊길 수 있습니다. ENA 후에도 Health가 정상인지 확인하세요.
            운영 상태만 변경하며 Apply와 Save는 실행하지 않습니다.</span>
        </p>
        {allowed && (
          <>
            <label>
              작업 사유 · {role} · 2~300자
              <textarea required disabled={busy} minLength={2} maxLength={300} rows={2}
                value={reason} placeholder="점검 목적과 작업 번호를 입력하세요. 비밀번호는 입력하지 마세요."
                onChange={e => { setReason(e.target.value); setAck(""); }} />
              {!validReason && <small role="alert">줄바꿈과 제어 문자를 빼고 한 줄로 입력하세요.</small>}
            </label>
            <label className="check alc-ack">
              <input type="checkbox" checked={ack === review} disabled={busy}
                onChange={e => setAck(e.target.checked ? review : "")} />
              {scopeName} {action} 대상과 서비스 영향을 확인했습니다.
            </label>
          </>
        )}
      </div>
      <div className="modal-footer alc-footer">
        <button className="btn" type="button" disabled={busy} onClick={onCancel}>
          {allowed ? "취소" : "닫기"}
        </button>
        <button type="button" className={allowed ? `btn ${desired ? "primary" : "danger"}` : "btn"}
          disabled={!ready}
          onClick={() => {
            if (!ready) return;
            setAck("");
            if (controlPlan(device, service, member, state.services, state.members, scope, account).allowed)
              onRequest(scope, clean);
          }}>
          {busy ? "요청 중…" : allowed ? `PC에 ${action} 요청` : "제어 잠금"}
        </button>
      </div>
    </>
  );
}
