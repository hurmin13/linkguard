import { env } from "cloudflare:workers";
import {
  ApiError,
  mutationGuard,
  readState,
  responseError,
} from "@/lib/server";
import { configHash, configRows, type Baseline } from "@/lib/operations";
export const dynamic = "force-dynamic";
const json = (body: unknown) =>
  Response.json(body, { headers: { "Cache-Control": "private, no-store" } });
async function scoped(request: Request, id: unknown) {
  const state = await readState(request),
    d = state.devices.find((d) => d.id === id);
  if (!d || d.restricted)
    throw new ApiError(403, "장비 전체 조회 권한이 필요합니다.");
  const db = env.DB!,
    key = "l4-reference/" + d.id;
  const raw = await db
    .prepare("SELECT value FROM meta WHERE key=?")
    .bind(key)
    .first<string>("value");
  const baseline: Baseline | null = raw ? JSON.parse(raw) : null;
  return { db, d, key, baseline, state };
}
export async function GET(request: Request) {
  try {
    const { baseline } = await scoped(
      request,
      new URL(request.url).searchParams.get("device"),
    );
    return json({ baseline });
  } catch (e) {
    return responseError(e);
  }
}
export async function POST(request: Request) {
  try {
    mutationGuard(request);
    const body = (await request.json()) as Record<string, unknown>;
    const { db, d, key, baseline, state } = await scoped(request, body.device);
    if (state.preview || state.account.role !== "owner")
      throw new ApiError(403, "기준 저장은 총괄 관리자만 가능합니다.");
    if (
      d.busy ||
      (d.source !== "demo" &&
        (d.status !== "healthy" || !d.checkedAt || d.stale))
    )
      throw new ApiError(409, "최근 정상 수집본이 필요합니다.");
    const rows = configRows(state, d.id);
    if (!rows.length)
      throw new ApiError(409, "비어 있는 구성은 저장할 수 없습니다.");
    const conflict = new ApiError(
      409,
      "비교 중 구성이 변경되었습니다. 새로고침 후 다시 확인하세요.",
    );
    if (
      body.previous !== (baseline?.id ?? null) ||
      body.hash !== (await configHash(rows))
    )
      throw conflict;
    const at = new Date().toISOString(),
      id = crypto.randomUUID();
    const value = JSON.stringify({ id, at, by: state.account.name, rows });
    if (new TextEncoder().encode(value).length > 1750000)
      throw new ApiError(413, "구성이 너무 큽니다. JSON으로 내보내세요.");
    const write = baseline
      ? db
          .prepare(
            "UPDATE meta SET value=? WHERE key=? AND json_extract(value,'$.id')=?",
          )
          .bind(value, key, baseline.id)
      : db
          .prepare("INSERT OR IGNORE INTO meta(key,value) VALUES(?,?)")
          .bind(key, value);
    const [saved] = await db.batch([
      write,
      db
        .prepare(
          "INSERT INTO audits(id,at,actor,actor_id,effective_role,action,target,device_id,before,after,reason,result) SELECT ?,?,?,?,?,?,?,?,?,?,?,? WHERE changes()=1",
        )
        .bind(
          id,
          at,
          state.account.name,
          state.account.id,
          "owner",
          "구성 기준 저장",
          d.name,
          d.id,
          baseline?.at ?? null,
          at,
          rows.length +
            "개 항목 · " +
            (d.source === "demo" ? "데모" : "실장비"),
          "success",
        ),
    ]);
    if (!saved.meta.changes) throw conflict;
    return json({
      ok: true,
      message: "현재 구성을 비교 기준으로 저장했습니다.",
    });
  } catch (e) {
    return responseError(e);
  }
}
