import type { CapturePlan, CaptureStatus } from "@/lib/capture";
import { jsonPost } from "./relay";

async function pc(path: string, body: unknown, timeout = 20000) {
  let response: Response;
  try {
    response = await fetch("http://127.0.0.1:18742/" + path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      mode: "cors",
      credentials: "omit",
      referrerPolicy: "no-referrer",
      redirect: "error",
      cache: "no-store",
      signal: AbortSignal.timeout(timeout),
      body: JSON.stringify(body),
    });
  } catch {
    throw Error(
      "관리 PC의 Start-Capture.cmd 실행 상태와 브라우저 로컬 네트워크 권한을 확인하세요.",
    );
  }
  if (!response.ok)
    throw Error(
      ((await response.json()) as { error?: string }).error ||
        "장비 연결 키와 시각을 확인하세요.",
    );
  return response;
}
async function signed(
  deviceId: string,
  op: string,
  id?: string,
  plan?: CapturePlan,
) {
  const challenge = (await (await pc("challenge", { deviceId })).json()) as {
    nonce: string;
    captureReady?: boolean;
    captureSeconds?: number[];
    captureVendor?: string;
  };
  if (!challenge.captureReady)
    throw Error("관리 PC에서 이 장비의 캡처를 허용하세요.");
  if (
    op === "start" &&
    plan &&
    !(challenge.captureSeconds ?? [60]).includes(plan.seconds)
  )
    throw Error(
      "선택한 수집 시간은 현재 연결 프로그램에서 지원하지 않습니다. 최신 ZIP의 Start-Capture.cmd를 실행하세요.",
    );
  if (
    (op === "probe" || plan?.mode === "alteon") &&
    challenge.captureVendor !== "Alteon"
  )
    throw Error("최신 연결 프로그램에서 해당 Alteon의 캡처를 허용하세요.");
  const { payload, signature } = await jsonPost("/api/capture", {
    deviceId,
    nonce: challenge.nonce,
    op,
    id,
    plan,
    confirm: op === "start",
  });
  return pc(
    "execute",
    { deviceId, payload, signature },
    op === "probe" ? 60000 : 20000,
  );
}
export async function action(
  deviceId: string,
  op: "start" | "status" | "stop" | "clear" | "probe",
  id?: string,
  plan?: CapturePlan,
): Promise<CaptureStatus> {
  const r = (await (await signed(deviceId, op, id, plan)).json()) as {
    capture?: CaptureStatus;
    error?: string;
  };
  if (!r.capture) throw Error(r.error || "수집 상태를 확인할 수 없습니다.");
  return r.capture;
}
export async function readCapture(deviceId: string, s: CaptureStatus) {
  const r = await signed(deviceId, "read", s.id);
  if (!r.headers.get("content-type")?.includes("application/octet-stream"))
    throw Error(
      ((await r.json()) as { error?: string }).error ||
        "수집 파일을 확인할 수 없습니다.",
    );
  if (
    Number(r.headers.get("content-length")) !== s.size ||
    s.size > 32 * 1024 * 1024
  )
    throw Error("수집 크기를 확인하세요.");
  const data = await r.arrayBuffer();
  const digest = await crypto.subtle.digest("SHA-256", data);
  if (
    Array.from(new Uint8Array(digest), (b) =>
      b.toString(16).padStart(2, "0"),
    ).join("") !== s.sha256
  )
    throw Error("관리 PC에서 받은 파일의 SHA-256이 다릅니다.");
  return data;
}
