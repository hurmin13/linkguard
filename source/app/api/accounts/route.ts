import { context, mutationGuard, ApiError, responseError } from "@/lib/server";
import { validScope } from "@/lib/policy";
import { accounts, audits, devices, services } from "@/db/schema";
import { liveData } from "@/lib/live";
import { eq } from "drizzle-orm";
export async function POST(request: Request) {
  try {
    mutationGuard(request);
    const { db, actual, account } = await context(request);
    if (account.role !== "owner")
      throw new ApiError(403, "계정 관리는 총괄 관리자만 가능합니다.");
    const b = (await request.json()) as Record<string, unknown>;
    if (
      typeof b.name !== "string" ||
      !b.name.trim() ||
      b.name.length > 60 ||
      typeof b.email !== "string" ||
      !/^\S+@\S+\.\S+$/.test(b.email) ||
      b.email.length > 150 ||
      !["operator", "viewer"].includes(String(b.role)) ||
      !validScope(b.scope) ||
      typeof b.active !== "boolean"
    )
      throw new ApiError(400, "계정 정보와 권한 범위를 확인해 주세요.");
    const id = typeof b.id === "string" ? b.id : crypto.randomUUID();
    if (id === "owner")
      throw new ApiError(400, "총괄 관리자 계정은 변경할 수 없습니다.");
    const existing = (
      await db.select().from(accounts).where(eq(accounts.id, id))
    )[0];
    if (b.id && !existing) throw new ApiError(404, "계정을 찾을 수 없습니다.");
    const email = b.email.trim().toLowerCase();
    if (existing && email !== existing.email)
      throw new ApiError(400, "등록된 계정의 이메일은 변경할 수 없습니다.");
    const duplicate = (
      await db.select().from(accounts).where(eq(accounts.email, email))
    )[0];
    if (duplicate && duplicate.id !== id)
      throw new ApiError(409, "이미 등록된 이메일입니다.");
    const [ds, ss] = await Promise.all([
      db.select().from(devices),
      db.select({ id: services.id }).from(services),
    ]);
    ss.push(...(await liveData(db, ds)).services);
    if (
      b.scope.devices.some((id) => !ds.some((d) => d.id === id)) ||
      b.scope.services.some((id) => !ss.some((s) => s.id === id))
    )
      throw new ApiError(
        400,
        "존재하지 않는 장비 또는 서비스가 선택되었습니다.",
      );
    const scope = b.scope.all
      ? { all: true, devices: [], services: [] }
      : b.scope;
    if (!scope.all && !scope.devices.length && !scope.services.length)
      throw new ApiError(
        400,
        "관리할 장비나 서비스를 하나 이상 선택해 주세요.",
      );
    const values = {
      name: b.name.trim(),
      email,
      role: String(b.role),
      scope: JSON.stringify(scope),
      active: b.active ? 1 : 0,
    };
    await db.batch([
      existing
        ? db.update(accounts).set(values).where(eq(accounts.id, id))
        : db
            .insert(accounts)
            .values({
              id,
              ...values,
              demo: 0,
              createdAt: new Date().toISOString(),
            }),
      db
        .insert(audits)
        .values({
          id: crypto.randomUUID(),
          at: new Date().toISOString(),
          actor: actual.name,
          actorId: actual.id,
          effectiveRole: account.role,
          action: existing ? "계정 권한 수정" : "계정 등록",
          target: email,
          before: existing
            ? JSON.stringify({
                role: existing.role,
                scope: JSON.parse(existing.scope),
                active: existing.active,
              })
            : null,
          after: JSON.stringify({
            role: values.role,
            scope,
            active: values.active,
          }),
          reason: "계정 및 접근 범위 설정",
          result: "success",
        }),
    ]);
    return Response.json({ ok: true });
  } catch (e) {
    return responseError(e);
  }
}
