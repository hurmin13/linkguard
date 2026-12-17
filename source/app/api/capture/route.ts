import { env } from "cloudflare:workers";
import { context, mutationGuard, responseError, ApiError } from "@/lib/server";
import {
  isTarget,
  invalidPlan,
  captureDuration,
  type CapturePlan,
} from "@/lib/capture";
export const dynamic = "force-dynamic";

const actions = {
  start: "시작",
  stop: "수신 중지",
  read: "파일 열기",
  clear: "임시본 비우기",
  status: "조회",
  probe: "장비 상태 확인",
};
export async function POST(request: Request) {
  try {
    mutationGuard(request);
    const { actual, account, preview } = await context(request);
    if (preview || account.role !== "owner" || actual.role !== "owner")
      throw new ApiError(403, "총괄 관리자만 패킷을 수집할 수 있습니다.");
    const raw = await request.text();
    if (raw.length > 3000) throw new ApiError(400, "요청이 너무 큽니다.");
    const body = JSON.parse(raw);
    if (
      !body ||
      typeof body.deviceId !== "string" ||
      typeof body.nonce !== "string" ||
      !/^[a-f0-9]{48}$/.test(body.nonce) ||
      typeof body.op !== "string" ||
      !Object.hasOwn(actions, body.op)
    )
      throw new ApiError(400, "수집 요청을 확인하세요.");
    const { deviceId, nonce } = body,
      op = body.op as keyof typeof actions;
    let plan: CapturePlan | undefined;
    if (op === "start") {
      const problem = invalidPlan(body.plan);
      if (problem || body.confirm !== true)
        throw new ApiError(400, problem || "수집 대상을 확인하세요.");
      plan = body.plan;
    }
    if (
      !["start", "status", "probe"].includes(op) &&
      (typeof body.id !== "string" || !/^[a-f0-9-]{36}$/.test(body.id))
    )
      throw new ApiError(400, "수집 번호를 확인하세요.");
    const db = env.DB!;
    const d = await db
      .prepare(
        "SELECT d.vendor,d.model,d.mgmt_ip host,d.name,l.port,l.secret FROM devices d JOIN device_links l ON d.id=l.device_id WHERE d.id=? AND d.source!='demo'",
      )
      .bind(deviceId)
      .first<{
        vendor: string;
        model: string;
        host: string;
        name: string;
        port: number;
        secret: string;
      }>();
    if (!d || !isTarget(d))
      throw new ApiError(
        400,
        "연결된 F5 BIG-IP TMOS 또는 Alteon ADC를 선택하세요.",
      );
    if (plan && invalidPlan(plan, d.vendor))
      throw new ApiError(400, "등록 벤더와 수집 방식이 다릅니다.");
    if (op === "probe" && d.vendor !== "Alteon")
      throw new ApiError(400, "Alteon 전용 조회입니다.");
    const jobId = crypto.randomUUID();
    const payload = JSON.stringify({
      kind: "capture",
      op,
      jobId,
      deviceId,
      actorId: account.id,
      vendor: d.vendor,
      host: d.host,
      port: d.port,
      nonce,
      exp: Math.floor(Date.now() / 1000) + 55,
      plan,
      id: op === "start" ? jobId : op === "status" ? undefined : body.id,
    });
    const enc = new TextEncoder();
    const key = await crypto.subtle.importKey(
      "raw",
      enc.encode(d.secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    const sig = await crypto.subtle.sign(
      "HMAC",
      key,
      enc.encode("request\n" + payload),
    );
    if (op !== "status") {
      const reason = plan
        ? [
            d.vendor,
            plan.proto.toUpperCase(),
            captureDuration(plan.seconds),
            plan.count + "패킷",
            plan.snap ? plan.snap + " B" : "전체 길이",
          ].join(" · ")
        : "관리 PC 요청";
      const result = await db
        .prepare(
          "INSERT INTO audits(id,at,actor,actor_id,effective_role,action,target,device_id,reason,result) SELECT ?,?,?,?,?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM device_links WHERE device_id=? AND secret=?)",
        )
        .bind(
          jobId,
          new Date().toISOString(),
          account.name,
          account.id,
          account.role,
          "패킷 캡처 " + actions[op] + " 요청 발급",
          d.name,
          deviceId,
          reason,
          "success",
          deviceId,
          d.secret,
        )
        .run();
      if (!result.meta.changes)
        throw new ApiError(409, "장비 연결이 변경되었습니다.");
    }
    return Response.json(
      {
        payload,
        signature: Array.from(new Uint8Array(sig), (x) =>
          x.toString(16).padStart(2, "0"),
        ).join(""),
      },
      { headers: { "Cache-Control": "private, no-store" } },
    );
  } catch (e) {
    return responseError(
      e instanceof SyntaxError
        ? new ApiError(400, "요청 형식을 확인하세요.")
        : e,
    );
  }
}
