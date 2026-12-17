import type { Device } from "./types";

export const F5_BATCH_LIMIT = 4;
export const F5_BUILD = "2.6.1";
type LabState = {
  lab?: string;
  build?: string;
  mode?: "pc" | "web";
  phase?: string;
  host?: string;
  port?: number;
  writable?: boolean;
  ok?: boolean;
};
export type F5Outcome = { id: string; ok: boolean; message: string };

// The current inventory has no separate platform/tenant field. Never use an
// rSeries model number or a generic F5 vendor label as tenant evidence.
export function f5Block(d: Device): string {
  if (d.vendor !== "F5" || !["inventory", "live"].includes(d.source)) return "F5 실장비만 선택 가능";
  if (d.restricted) return "장비 조회 권한 필요";
  if (!d.id || !d.mgmtIp || d.mgmtIp !== d.mgmtIp.trim()) return "장비 식별 정보 확인 필요";
  const identity = [d.name, d.model, d.version, d.software?.version].join(" ");
  if (/f5[\s_.-]*os|플랫폼[\s_.-]*관리|platform[\s_.-]*(?:mgmt|management)/i.test(identity + " " + d.mgmtIp))
    return "F5OS 플랫폼 관리 주소 제외";
  if (!/big[\s_.-]*ip|tmos|tenant|테넌트/i.test(identity) &&
      !/(?:^|[\s_-])i\d{4,5}(?:[\s_-]|$)/i.test(d.model))
    return "BIG-IP 장비 또는 테넌트 구분 필요";
  if (!d.paired) return "아래에서 연결 파일 발급 필요";
  if (d.port !== 443) return "HTTPS 443 연결만 지원";
  if (d.busy) return "장비 작업 중";
  return "";
}

const phases = new Map([
  ["idle", "PC 도우미에서 이 장비의 웹 연결을 시작하세요."],
  ["busy", "관리 PC에서 작업 중입니다. 완료 후 직접 확인하세요."],
  ["auth", "인증 또는 권한 오류로 중단했습니다. PC에서 계정을 확인하세요."],
  ["expired", "PC 세션이 만료되었습니다. PC에서 다시 연결하세요."],
  ["failed", "이전 조회가 중단되었습니다. PC 도우미의 진단을 확인하세요."],
  ["closed", "PC에서 이 장비의 연결을 종료했습니다."],
]);

function labBlock(d: Device, state: LabState) {
  if (state?.writable === true)
    return "1회 승인 대기 상태입니다. 실장비 연결에서 이 장비의 ‘지금 수집’을 사용하세요.";
  if (state?.ok === false || state?.lab !== "F5-RO" || ![F5_BUILD,"2.6.0","2.5.0"].includes(state.build ?? ""))
    return "관리 PC에서 F5 조회 전용 도우미 " + F5_BUILD + "을 실행하세요.";
  if (state.host !== d.mgmtIp || state.port !== 443 || state.port !== d.port)
    return "PC 연결 파일의 주소 또는 포트가 웹 등록 정보와 일치하지 않습니다.";
  if (state.mode !== "web" || state.phase !== "web")
    return phases.get(state.phase ?? "") ?? "PC의 웹 연결 준비 상태를 확인할 수 없습니다.";
  return "";
}

// Selection is the upper bound. An empty, stale or invalid selection must
// never become an implicit "all devices" call. No credential or retry path.
export async function collectSelectedF5(
  devices: Device[],
  selected: readonly string[],
  inspect: (d: Device) => Promise<LabState>,
  sync: (d: Device) => Promise<string>,
  inspectOnly: boolean,
): Promise<F5Outcome[]> {
  const ids = [...new Set(selected)];
  if (ids.length > F5_BATCH_LIMIT) throw new Error("BIG-IP 장비를 최대 4대까지 선택하세요.");
  return Promise.all(ids.map(async id => {
    const fail = (message: string): F5Outcome => ({ id, ok: false, message });
    const matches = devices.filter(d => d.id === id);
    if (matches.length !== 1) return fail("장비 등록 정보를 다시 확인하세요.");
    const d = matches[0];
    const blocked = f5Block(d);
    if (blocked) return fail(blocked);
    if (devices.some(x => x.source !== "demo" && x.id !== id && x.mgmtIp === d.mgmtIp))
      return fail("등록 주소가 중복되어 대상을 확정할 수 없습니다.");
    try {
      const issue = labBlock(d, await inspect(d));
      if (issue) return fail(issue);
    } catch {
      return fail("PC 도우미의 실행 상태와 브라우저의 로컬 네트워크 권한을 확인하세요.");
    }
    if (inspectOnly) return { id, ok: true, message: "웹 연결 준비 완료 · 장비 요청 없음" };
    try {
      await sync(d);
      return { id, ok: true, message: "BIG-IP 웹 수집 및 저장 완료" };
    } catch (error) {
      // Never echo an arbitrary connector error or raw vendor response.
      const code = error instanceof Error && /\bHTTP\s+(401|403)\b/i.exec(error.message);
      return fail(code
        ? "HTTP " + code[1] + " · 인증 또는 권한 오류로 중단했습니다. 자동 재시도하지 않습니다."
        : "웹 수집 또는 저장에 실패했습니다. PC 진단과 마지막 웹 저장 시각을 확인하세요.");
    }
  }));
}
