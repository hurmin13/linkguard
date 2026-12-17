import { OS_ACTION, OS_LIMIT } from "./os";
import { getChatGPTUser } from "@/app/chatgpt-auth";
import { getDb } from "@/db";
import { accounts, devices, services, members, audits } from "@/db/schema";
import { eq, and, isNull, desc } from "drizzle-orm";
import { liveData } from "./live";
import { initialize } from "./seed";
import { canViewDevice, canViewService } from "./policy";
import type { Account, Role, State } from "./types";
export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}
export function responseError(e: unknown) {
  if (e instanceof ApiError)
    return Response.json({ error: e.message }, { status: e.status });
  console.error("API error", e instanceof Error ? e.message : "Unknown");
  return Response.json(
    { error: "요청을 처리하지 못했습니다. 잠시 후 다시 시도해 주세요." },
    { status: 500 },
  );
}
export function toAccount(r: typeof accounts.$inferSelect): Account {
  return {
    id: r.id,
    email: r.email,
    name: r.name,
    role: r.role as Role,
    scope: JSON.parse(r.scope),
    active: r.active,
    demo: r.demo,
    linked: !!r.subjectId,
  };
}
export async function context(request: Request) {
  const identity = await getChatGPTUser();
  if (!identity) throw new ApiError(401, "로그인 후 이용해 주세요.");
  await initialize(identity);
  const db = getDb();
  let actual = (
    await db
      .select()
      .from(accounts)
      .where(eq(accounts.subjectId, identity.userId))
  )[0];
  if (!actual) {
    const pending = (
      await db
        .select()
        .from(accounts)
        .where(
          and(
            eq(accounts.email, identity.email.toLowerCase()),
            isNull(accounts.subjectId),
            eq(accounts.demo, 0),
            eq(accounts.active, 1),
          ),
        )
    )[0];
    if (pending) {
      await db
        .update(accounts)
        .set({ subjectId: identity.userId })
        .where(and(eq(accounts.id, pending.id), isNull(accounts.subjectId)));
      actual = (
        await db
          .select()
          .from(accounts)
          .where(eq(accounts.subjectId, identity.userId))
      )[0];
    }
  }
  if (!actual || !actual.active)
    throw new ApiError(
      403,
      "이 콘솔에 접근 권한이 없습니다. 관리자에게 계정 등록을 요청해 주세요.",
    );
  let effective = actual;
  const preview = request.headers.get("x-demo-account");
  if (preview) {
    if (actual.role !== "owner")
      throw new ApiError(
        403,
        "권한 미리보기는 총괄 관리자만 사용할 수 있습니다.",
      );
    const target = (
      await db.select().from(accounts).where(eq(accounts.id, preview))
    )[0];
    if (!target || !target.demo || !target.active)
      throw new ApiError(400, "사용할 수 없는 데모 계정입니다.");
    effective = target;
  }
  return {
    db,
    actual: toAccount(actual),
    account: toAccount(effective),
    preview: !!preview,
  };
}
export function mutationGuard(request: Request) {
  if (!request.headers.get("content-type")?.startsWith("application/json"))
    throw new ApiError(415, "JSON 요청만 허용합니다.");
  const origin = request.headers.get("origin");
  if (
    request.headers.get("sec-fetch-site") === "cross-site" ||
    (origin && origin !== new URL(request.url).origin)
  )
    throw new ApiError(403, "다른 사이트에서 보낸 요청은 허용하지 않습니다.");
}
export async function readState(request: Request): Promise<State> {
  const { db, actual, account, preview } = await context(request);
  const [original, baseServices, baseMembers, logs, users] = await Promise.all([
    db.select().from(devices),
    db.select().from(services),
    db.select().from(members),
    db.select().from(audits).orderBy(desc(audits.at)).limit(500),
    actual.role === "owner" ? db.select().from(accounts) : Promise.resolve([]),
  ]);
  const live = await liveData(
    db,
    original.filter((d) => !preview || d.source === "demo"),
  );
  const ds = live.devices,
    ss = [
      ...baseServices.map((s) => ({ ...s, group: "demo_pool_" + s.id })),
      ...live.services,
    ],
    ms = [...baseMembers, ...live.members];
  const visible = ss.filter((s) => canViewService(account, s)),
    sids = new Set(visible.map((s) => s.id)),
    dids = new Set(visible.map((s) => s.deviceId));
  return {
    account,
    actualName: actual.name,
    isOwner: actual.role === "owner",
    preview,
    previewOptions: users.filter((a) => a.demo && a.active).map(toAccount),
    devices: ds
      .filter((d) => canViewDevice(account, d.id) || dids.has(d.id))
      .map((d) =>
        canViewDevice(account, d.id)
          ? d
          : {
              ...d,
              cpu: null,
              connections: 0,
              throughput: 0,
              restricted: true,
              hardware: undefined,
              alteon: undefined,
              f5: undefined,
              writable: false,
              software: undefined,
              version: "미확인",
              history: [],
              error: "",
              note: "",
            },
      ),
    services: visible,
    members: ms.filter((m) => sids.has(m.serviceId)),
    accounts: account.role === "owner" ? users.map(toAccount) : [],
    audits: logs
      .map((a) =>
        a.result === "waiting" &&
        Date.now() - Date.parse(a.at) >
          (a.action === OS_ACTION ? OS_LIMIT : 150000)
          ? { ...a, result: "unknown" }
          : a,
      )
      .filter(
        (a) =>
          account.role === "owner" ||
          (!a.action.startsWith("패킷 캡처 ") &&
            !a.action.startsWith("UCS ") &&
            !a.action.startsWith("Alteon CFG ") &&
            (a.serviceId
              ? sids.has(a.serviceId)
              : a.deviceId
                ? ds.some((d) => d.id === a.deviceId) &&
                  canViewDevice(account, a.deviceId)
                : false)),
      ),
    fetchedAt: new Date().toISOString(),
    mode: ds.some((d) => d.source !== "demo") ? "mixed" : "demo",
  };
}
