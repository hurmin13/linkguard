import { samples } from "./samples";
import { getDb } from "@/db";
import { accounts, devices, services, members, meta } from "@/db/schema";
import { eq } from "drizzle-orm";
import type { ChatGPTUser } from "@/app/chatgpt-auth";
export async function initialize(user: ChatGPTUser) {
  const db = getDb();
  if ((await db.select().from(meta).where(eq(meta.key, "seed-v1"))).length)
    return;
  const now = new Date().toISOString();
  const { ds, ss, ms } = samples(now);
  await db.batch([
    db
      .insert(accounts)
      .values({
        id: "owner",
        subjectId: user.userId,
        email: user.email.toLowerCase(),
        name: user.fullName || "관리자",
        role: "owner",
        scope: JSON.stringify({ all: true, devices: [], services: [] }),
        active: 1,
        demo: 0,
        createdAt: now,
      })
      .onConflictDoNothing(),
    db
      .insert(accounts)
      .values([
        {
          id: "demo-operator",
          email: "operator@example.com",
          name: "서울 DC 운영자",
          role: "operator",
          scope: JSON.stringify({
            all: false,
            devices: ["d1", "d2", "d3", "d4"],
            services: [],
          }),
          active: 1,
          demo: 1,
          createdAt: now,
        },
        {
          id: "demo-service",
          email: "service@example.com",
          name: "고객 포털 담당자",
          role: "operator",
          scope: JSON.stringify({ all: false, devices: [], services: ["s1"] }),
          active: 1,
          demo: 1,
          createdAt: now,
        },
        {
          id: "demo-viewer",
          email: "viewer@example.com",
          name: "모니터링 담당자",
          role: "viewer",
          scope: JSON.stringify({ all: true, devices: [], services: [] }),
          active: 1,
          demo: 1,
          createdAt: now,
        },
      ])
      .onConflictDoNothing(),
    ...ds.map((d) => db.insert(devices).values(d).onConflictDoNothing()),
    ...ss.map((s) => db.insert(services).values(s).onConflictDoNothing()),
    ...ms.map((m) => db.insert(members).values(m).onConflictDoNothing()),
    db
      .insert(meta)
      .values({ key: "seed-v1", value: now })
      .onConflictDoNothing(),
  ]);
}
