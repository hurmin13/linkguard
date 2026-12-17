import { env } from "cloudflare:workers";
import { z } from "zod";
import { ApiError, context, mutationGuard, responseError } from "@/lib/server";
import { planLabel, validPlan, backupTarget } from "@/lib/backup";

const send = (v: unknown) =>
  Response.json(v, { headers: { "Cache-Control": "private, no-store" } });
const enc = new TextEncoder();
const forbidden = () =>
  new ApiError(403, "총괄 관리자만 구성 백업을 관리할 수 있습니다.");
const date = z.string().datetime({ offset: true });
const file = z
  .object({
    id: z.string().regex(/^[a-f0-9]{32}$/),
    at: date,
    startedAt: date,
    trigger: z.enum(["manual", "scheduled", "verify"]),
    status: z.enum(["success", "warning", "failed", "skipped"]),
    message: z.string().max(240),
    name: z
      .string()
      .regex(/^[A-Za-z0-9_-]{1,100}\.(?:ucs|cfg)$/)
      .optional(),
    remote: z
      .string()
      .regex(/^l4u_[a-f0-9]{32}\.ucs$/)
      .optional(),
    size: z
      .number()
      .int()
      .positive()
      .max(32 * 1024 ** 3)
      .optional(),
    sha256: z
      .string()
      .regex(/^[a-f0-9]{64}$/)
      .optional(),
  })
  .refine(
    (x) =>
      !["success", "warning"].includes(x.status) ||
      !!(x.name && x.sha256 && x.size),
  );
const status = z.object({
  plan: z
    .object({
      frequency: z.enum(["off", "daily", "weekly"]),
      clock: z.string(),
      weekday: z.number(),
    })
    .refine(validPlan),
  nextAt: date.nullable(),
  reportedAt: date,
  latest: file.nullable(),
  history: z.array(file).max(30),
  folder: z.string().regex(/^(F5|ALT)_[a-f0-9]{12}$/),
  phase: z.enum([
    "idle",
    "ssh",
    "dump",
    "queued",
    "connect",
    "create",
    "transfer",
    "check",
    "cleanup",
    "storage",
  ]),
  received: z.number().int().nonnegative(),
  total: z.number().int().nonnegative(),
});
const actions = {
  status: "상태 조회",
  plan: "예약 변경",
  manual: "즉시 백업",
  verify: "파일 재검증",
};
const opSchema = z.enum(["status", "plan", "manual", "verify"]);
async function authorize(request: Request) {
  const ctx = await context(request);
  if (
    ctx.preview ||
    ctx.actual.role !== "owner" ||
    ctx.account.role !== "owner"
  )
    throw forbidden();
  return ctx.actual;
}
export async function getBackups(request: Request, legacy = false) {
  try {
    await authorize(request);
    const result = await env
      .DB!.prepare(
        "SELECT l.device_id id,m.value FROM device_links l JOIN devices d ON d.id=l.device_id JOIN meta m ON m.key=(CASE WHEN d.vendor='F5' THEN 'ucs/' ELSE 'backup/' END)||l.device_id WHERE d.vendor='F5' OR (d.vendor='Alteon' AND ?=1)",
      )
      .bind(legacy ? 0 : 1)
      .all<{ id: string; value: string }>();
    return send({
      reports: Object.fromEntries(
        result.results.map((r) => [r.id, JSON.parse(r.value)]),
      ),
    });
  } catch (e) {
    return responseError(e);
  }
}
export async function postBackup(request: Request, legacy = false) {
  try {
    mutationGuard(request);
    const account = await authorize(request),
      sql = env.DB!,
      body = (await request.json()) as Record<string, unknown>;
    if (typeof body.deviceId !== "string")
      throw new ApiError(400, "대상 장비를 확인하세요.");
    const id = body.deviceId;
    const link = await sql
      .prepare(
        "SELECT d.vendor,d.model,d.mgmt_ip host,d.name,l.port,l.secret FROM devices d JOIN device_links l ON d.id=l.device_id WHERE d.id=? AND d.source!='demo'",
      )
      .bind(id)
      .first<{
        vendor: string;
        model: string;
        name: string;
        host: string;
        port: number;
        secret: string;
      }>();
    if (!link || !backupTarget(link) || (legacy && link.vendor !== "F5"))
      throw new ApiError(
        400,
        "연결된 BIG-IP TMOS 또는 Alteon 장비가 필요합니다.",
      );
    const alt = link.vendor === "Alteon";
    const kind = alt ? "alteon-dump" : "ucs";
    const key = await crypto.subtle.importKey(
      "raw",
      enc.encode(link.secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign", "verify"],
    );
    const now = Math.floor(Date.now() / 1000);
    if (body.action === "request") {
      const op = opSchema.safeParse(body.op);
      if (
        !op.success ||
        typeof body.nonce !== "string" ||
        !/^[a-f0-9]{48}$/.test(body.nonce)
      )
        throw new ApiError(400, "작업 또는 연결 상태를 확인하세요.");
      let plan;
      if (op.data === "plan") {
        if (!validPlan(body.plan))
          throw new ApiError(400, "시각과 요일을 확인하세요.");
        const { clock, frequency, weekday } = body.plan;
        plan = { clock, frequency, weekday };
      }
      if (op.data !== "status" && body.confirm !== true)
        throw new ApiError(400, "작업 대상을 확인하세요.");
      const jobId = crypto.randomUUID(),
        payload = JSON.stringify({
          jobId,
          actorId: account.id,
          deviceId: id,
          vendor: link.vendor,
          host: link.host,
          port: link.port,
          kind,
          op: op.data,
          plan,
          nonce: body.nonce,
          exp: now + 80,
        });
      const sig = await crypto.subtle.sign(
        "HMAC",
        key,
        enc.encode("request\n" + payload),
      );
      return send({
        payload,
        signature: Array.from(new Uint8Array(sig), (b) =>
          b.toString(16).padStart(2, "0"),
        ).join(""),
        jobId,
      });
    }
    if (
      body.action !== "report" ||
      typeof body.payload !== "string" ||
      body.payload.length > 64000 ||
      typeof body.signature !== "string" ||
      !/^[a-f0-9]{64}$/.test(body.signature)
    )
      throw new ApiError(400, "서명된 백업 결과가 필요합니다.");
    const bytes = Uint8Array.from(body.signature.match(/../g)!, (s) =>
      parseInt(s, 16),
    );
    if (
      !(await crypto.subtle.verify(
        "HMAC",
        key,
        bytes,
        enc.encode("result\n" + body.payload),
      ))
    )
      throw new ApiError(403, "백업 결과 서명이 올바르지 않습니다.");
    const report = JSON.parse(body.payload),
      op = opSchema.safeParse(report.op);
    if (
      report.kind !== kind ||
      !op.success ||
      report.actorId !== account.id ||
      report.deviceId !== id ||
      !Number.isInteger(report.exp) ||
      report.exp < now ||
      report.exp > now + 150 ||
      !z.string().uuid().safeParse(report.jobId).success
    )
      throw new ApiError(409, "대상 또는 작업 유효 시간을 확인하세요.");
    const parsed = status.safeParse(report.state);
    if (!report.ok || !parsed.success)
      throw new ApiError(
        422,
        "백업 요청을 처리하지 못했습니다. 관리 PC에서 진행 중인 작업과 저장소를 확인하세요.",
      );
    const state = parsed.data;
    const records = state.latest
      ? [...state.history, state.latest]
      : state.history;
    if (
      !state.folder.startsWith(alt ? "ALT_" : "F5_") ||
      records.some(
        (r) =>
          (r.name && !r.name.endsWith(alt ? ".cfg" : ".ucs")) ||
          (alt && r.remote),
      ) ||
      (alt &&
        ["create", "cleanup", "connect", "transfer"].includes(state.phase)) ||
      (!alt && ["ssh", "dump"].includes(state.phase))
    )
      throw new ApiError(422, "등록 벤더와 백업 형식이 일치하지 않습니다.");
    const statements = [
      sql
        .prepare(
          "INSERT INTO meta(key,value) SELECT ?,? WHERE EXISTS(SELECT 1 FROM device_links WHERE device_id=? AND secret=?) ON CONFLICT(key) DO UPDATE SET value=excluded.value WHERE json_extract(meta.value,'$.reportedAt')<=json_extract(excluded.value,'$.reportedAt')",
        )
        .bind(
          (alt ? "backup/" : "ucs/") + id,
          JSON.stringify(state),
          id,
          link.secret,
        ),
    ];
    if (op.data !== "status")
      statements.push(
        sql
          .prepare(
            "INSERT OR IGNORE INTO audits(id,at,actor,actor_id,effective_role,action,target,device_id,reason,result) SELECT ?,?,?,?,?,?,?,?,?,? WHERE changes()=1",
          )
          .bind(
            report.jobId,
            new Date().toISOString(),
            account.name,
            account.id,
            account.role,
            (alt ? "Alteon CFG " : "UCS ") + actions[op.data] + " 요청",
            link.name,
            id,
            op.data === "plan"
              ? planLabel(state.plan) + " · 관리 PC에 저장"
              : "관리 PC에서 접수 · 완료 여부는 구성 자동 백업 이력에서 확인",
            "success",
          ),
      );
    await sql.batch(statements);
    return send({ ok: true, backup: state });
  } catch (e) {
    return responseError(e);
  }
}
