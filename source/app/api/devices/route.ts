import { context, mutationGuard, ApiError, responseError } from "@/lib/server";
import { devices, audits } from "@/db/schema";
import { eq, or, and, ne } from "drizzle-orm";
export async function POST(request: Request) {
  try {
    mutationGuard(request);
    const { db, actual, account } = await context(request);
    if (account.role !== "owner")
      throw new ApiError(403, "장비 등록은 총괄 관리자만 가능합니다.");
    const b = (await request.json()) as Record<string, unknown>;
    if (
      ["name", "vendor", "model", "mgmtIp", "zone", "organization"].some(
        (k) =>
          typeof b[k] !== "string" ||
          !(b[k] as string).trim() ||
          (b[k] as string).length > 80,
      )
    )
      throw new ApiError(400, "필수 장비 정보를 입력해 주세요.");
    const host = String(b.mgmtIp).trim().toLowerCase();
    if (
      !/^(?=.{1,80}$)[a-z0-9]+(?:[.-][a-z0-9]+)*$/.test(host) ||
      (/^([0-9.]+)$/.test(host) &&
        (host.split(".").length !== 4 ||
          host
            .split(".")
            .some((p) => Number(p) > 255 || String(Number(p)) !== p)))
    )
      throw new ApiError(400, "관리 IPv4 또는 DNS 이름을 확인하세요.");
    if (
      !["F5", "Alteon", "A10", "NetScaler", "기타"].includes(String(b.vendor))
    )
      throw new ApiError(400, "벤더를 확인하세요.");
    if (
      (
        await db
          .select()
          .from(devices)
          .where(
            and(
              ne(devices.source, "demo"),
              or(
                eq(devices.name, String(b.name).trim()),
                eq(devices.mgmtIp, host),
              ),
            ),
          )
      ).length
    )
      throw new ApiError(409, "동일한 이름 또는 관리 IP의 장비가 있습니다.");
    const id = crypto.randomUUID(),
      now = new Date().toISOString();
    await db.batch([
      db
        .insert(devices)
        .values({
          id,
          name: String(b.name).trim(),
          vendor: String(b.vendor).trim(),
          model: String(b.model).trim(),
          mgmtIp: host,
          zone: String(b.zone).trim(),
          organization: String(b.organization).trim(),
          version: "미확인",
          haRole: "미확인",
          status: "pending",
          cpu: null,
          connections: 0,
          throughput: 0,
          source: "inventory",
          lastSeen: now,
        }),
      db
        .insert(audits)
        .values({
          id: crypto.randomUUID(),
          at: now,
          actor: actual.name,
          actorId: actual.id,
          effectiveRole: account.role,
          action: "장비 등록",
          target: String(b.name),
          deviceId: id,
          before: null,
          after: "연동 대기",
          reason: "장비 인벤토리 등록",
          result: "success",
        }),
    ]);
    return Response.json({ ok: true, id });
  } catch (e) {
    return responseError(e);
  }
}
