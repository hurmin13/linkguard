import { OS_ACTION, OS_LIMIT, validImage, isoVersion } from "@/lib/os";
import { env } from "cloudflare:workers";
import { eq } from "drizzle-orm";
import { devices, links } from "@/db/schema";
import { ApiError, context, mutationGuard, responseError } from "@/lib/server";
import { expand, member, snapshot, supported, type Snapshot } from "@/lib/live";
import { canOperate } from "@/lib/policy";
import { mbps, isUp, isDown } from "@/lib/operations";
import { blockChange } from "@/lib/guards";
import { activeAlteon, controlPlan, controlReadback } from "@/lib/alteon-control";
import { f5Plan, f5Readback } from "@/lib/f5-control";

const output = (data: unknown) =>
  Response.json(data, { headers: { "Cache-Control": "no-store" } });
const hex = (buf: Uint8Array) =>
  Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
const enc = new TextEncoder();
const key = (secret: string) =>
  crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
const origin = "https://l4-console.example.invalid";
const adminOnly = () => new ApiError(403, "총괄 관리자 권한이 필요합니다.");
const collision = () =>
  new ApiError(
    409,
    "수집 또는 변경이 진행 중이거나 상태가 바뀌었습니다. 새로고침 후 확인하세요.",
  );

export async function POST(request: Request) {
  try {
    mutationGuard(request);
    const { db, actual, account, preview } = await context(request);
    if (preview || account.role === "viewer")
      throw new ApiError(403, "이 계정은 실장비 작업을 할 수 없습니다.");
    const owner = account.role === "owner";
    const b = (await request.json()) as Record<string, unknown>;
    if (typeof b.deviceId !== "string")
      throw new ApiError(400, "장비를 선택하세요.");
    const [device] = await db
      .select()
      .from(devices)
      .where(eq(devices.id, b.deviceId));
    if (
      !device ||
      device.source === "demo" ||
      !supported.includes(device.vendor)
    )
      throw new ApiError(400, "실장비 연동 대상이 아닙니다.");
    const [link] = await db
      .select()
      .from(links)
      .where(eq(links.deviceId, device.id));
    const now = Date.now(),
      at = new Date(now).toISOString(),
      sql = env.DB!;
    if (b.action === "pair" || b.action === "unlink") {
      if (!owner) throw adminOnly();
      const port = Number(b.port || 443),
        remove = b.action === "unlink";
      if (!Number.isInteger(port) || port < 1 || port > 65535)
        throw new ApiError(400, "유효한 HTTPS 포트를 입력하세요.");
      const secret = hex(crypto.getRandomValues(new Uint8Array(32)));
      if (link && b.rotate !== true)
        throw new ApiError(
          409,
          "기존 연결을 교체하려면 다시 발급을 확인하세요.",
        );
      const since = new Date(now - OS_LIMIT).toISOString();
      const op = remove
        ? sql
            .prepare(
              "DELETE FROM device_links WHERE device_id=? AND until<=? AND NOT EXISTS (SELECT 1 FROM audits WHERE device_id=? AND action=? AND result='waiting' AND at>?)",
            )
            .bind(device.id, now, device.id, OS_ACTION, since)
        : sql
            .prepare(
              "INSERT INTO device_links(device_id,secret,port,revision) VALUES(?,?,?,?) ON CONFLICT(device_id) DO UPDATE SET secret=excluded.secret, port=excluded.port, snapshot=NULL, error=NULL, checked_at=NULL, revision=revision+1, job=NULL, until=0 WHERE until<=? AND secret=? AND NOT EXISTS (SELECT 1 FROM audits WHERE device_id=? AND action=? AND result='waiting' AND at>?)",
            )
            .bind(
              device.id,
              secret,
              port,
              now,
              now,
              link?.secret || "",
              device.id,
              OS_ACTION,
              since,
            );
      const result = await sql.batch([
        op,
        sql
          .prepare(
            "INSERT INTO audits(id,at,actor,actor_id,effective_role,action,target,device_id,reason,result) SELECT ?,?,?,?,?,?,?,?,?,? WHERE changes()=1",
          )
          .bind(
            crypto.randomUUID(),
            at,
            actual.name,
            actual.id,
            account.role,
            remove ? "연결 해제" : "연결 파일 발급",
            device.name,
            device.id,
            remove ? "서명 키 및 수집본 삭제" : "장비별 서명 키 발급",
            "success",
          ),
        sql
          .prepare("DELETE FROM meta WHERE key IN (?,?,?) AND changes()=1")
          .bind(
            "l4-reference/" + device.id,
            "ucs/" + device.id,
            "backup/" + device.id,
          ),
      ]);
      if (!result[0].meta.changes) throw collision();
      return output(
        remove
          ? { ok: true }
          : {
              config: {
                origin,
                deviceId: device.id,
                name: device.name,
                vendor: device.vendor,
                host: device.mgmtIp,
                port,
                secret,
                caFile: "",
              },
            },
      );
    }
    if (!link) throw new ApiError(409, "먼저 장비 연결 파일을 발급하세요.");
    // Image jobs are independent of the short-lived LTM control lock. They never
    // overwrite the service snapshot, read errors, health, or member revision.
    if (b.action === "os" || b.action === "os-finish") {
      if (!owner) throw adminOnly();
      if (device.vendor !== "F5" || /f5os/i.test(device.model))
        throw new ApiError(400, "BIG-IP TMOS 관리 주소만 지원합니다.");
      const cryptoKey = await key(link.secret);
      if (b.action === "os-finish") {
        if (
          typeof b.jobId !== "string" ||
          typeof b.payload !== "string" ||
          b.payload.length > 4000 ||
          typeof b.signature !== "string" ||
          !/^[a-f0-9]{64}$/.test(b.signature)
        )
          throw new ApiError(400, "전송 증빙 형식을 확인하세요.");
        const sig = Uint8Array.from(b.signature.match(/../g)!, (s) =>
          parseInt(s, 16),
        );
        if (
          !(await crypto.subtle.verify(
            "HMAC",
            cryptoKey,
            sig,
            enc.encode("result\n" + b.payload),
          ))
        )
          throw new ApiError(403, "전송 결과 서명이 맞지 않습니다.");
        const proof = JSON.parse(b.payload);
        if (proof.jobId !== b.jobId) throw collision();
        const job = await sql
          .prepare(
            "SELECT after,result FROM audits WHERE id=? AND actor_id=? AND action=? AND device_id=?",
          )
          .bind(b.jobId, actual.id, OS_ACTION, device.id)
          .first<{ after: string; result: string }>();
        if (!job) throw collision();
        const { image } = JSON.parse(job.after);
        if (!validImage(image)) throw collision();
        const success =
          proof.ok === true &&
          proof.name === image.name &&
          proof.size === image.size &&
          proof.sha256 === image.sha256 &&
          proof.verified === true &&
          proof.targetVersion === isoVersion(image.name);
        if (proof.ok !== false && !success)
          throw new ApiError(
            422,
            "장비 파일명, 크기, 버전 또는 무결성 결과가 일치하지 않습니다.",
          );
        const result = success ? "success" : "failed";
        const message = success
          ? "장비 이미지 검증 완료 · 미설치"
          : String(proof.error || "전송 확인 실패").slice(0, 260);
        if (job.result === "waiting") {
          const done = await sql
            .prepare(
              "UPDATE audits SET after=?,result=?,reason=reason||? WHERE id=? AND result='waiting'",
            )
            .bind(
              JSON.stringify({
                image,
                verified: success,
                finishedAt: at,
                activeVersion: proof.version,
                volume: proof.volume,
              }),
              result,
              " · " + message,
              b.jobId,
            )
            .run();
          if (!done.meta.changes) throw collision();
        } else if (job.result !== result) throw collision();
        return output({ ok: true, result, message });
      }
      const kind = b.kind;
      if (
        !["catalog", "inspect", "stage"].includes(String(kind)) ||
        typeof kind !== "string" ||
        typeof b.nonce !== "string" ||
        !/^[a-f0-9]{48}$/.test(b.nonce)
      )
        throw new ApiError(400, "지원하지 않는 요청입니다.");
      let image;
      if (kind !== "catalog") {
        if (!validImage(b.image))
          throw new ApiError(
            400,
            "기본 BIG-IP ISO 파일과 SHA-256을 확인하세요.",
          );
        const { name, sha256, size } = b.image;
        image = { name, sha256, size };
      }
      const jobId = crypto.randomUUID();
      const payload = JSON.stringify({
        kind,
        jobId,
        deviceId: device.id,
        vendor: device.vendor,
        host: device.mgmtIp,
        port: link.port,
        exp: Math.floor(now / 1000) + 80,
        nonce: b.nonce,
        image,
        until: Math.floor((now + OS_LIMIT) / 1000),
      });
      const signature = hex(
        new Uint8Array(
          await crypto.subtle.sign(
            "HMAC",
            cryptoKey,
            enc.encode("request\n" + payload),
          ),
        ),
      );
      if (kind === "stage" && image) {
        if (
          b.confirm !== true ||
          typeof b.reason !== "string" ||
          b.reason.trim().length < 2 ||
          b.reason.length > 300
        )
          throw new ApiError(400, "전송 전 확인과 작업 사유가 필요합니다.");
        const reserved = await sql
          .prepare(
            "INSERT INTO audits(id,at,actor,actor_id,effective_role,action,target,device_id,after,reason,result) SELECT ?,?,?,?,?,?,?,?,?,?,'waiting' WHERE EXISTS (SELECT 1 FROM device_links WHERE device_id=? AND secret=? AND until<=?) AND NOT EXISTS (SELECT 1 FROM audits WHERE device_id=? AND action=? AND result='waiting' AND at>?)",
          )
          .bind(
            jobId,
            at,
            actual.name,
            actual.id,
            account.role,
            OS_ACTION,
            device.name + " · " + image.name,
            device.id,
            JSON.stringify({ image }),
            b.reason.trim(),
            device.id,
            link.secret,
            now,
            device.id,
            OS_ACTION,
            new Date(now - OS_LIMIT).toISOString(),
          )
          .run();
        if (!reserved.meta.changes)
          throw new ApiError(
            409,
            "이 장비에 진행 중인 작업이 있습니다. 전송 이력을 새로고침하세요.",
          );
      }
      return output({ jobId, deviceId: device.id, payload, signature });
    }

    const { device: d, services, members } = expand(device, link);
    if (b.action === "begin") {
      const memberJob = b.kind === "f5-member-v1";
      const guarded = memberJob || b.kind === "alteon-change-v1";
      const change = guarded || b.kind === "change";
      if (!change && (b.kind !== "sync" || !owner)) throw adminOnly();
      if (typeof b.nonce !== "string" || !/^[a-f0-9]{48}$/.test(b.nonce))
        throw new ApiError(400, "로컬 연결 확인이 필요합니다.");
      let target = device.name,
        reason = "관리 API 수집",
        sid: string | null = null,
        mid: string | null = null;
      let detail: Record<string, unknown> = {};
      if (change) {
        const m = members.find((m) => m.id === b.member),
          s = services.find((s) => s.id === m?.serviceId);
        if (!m || !s || !canOperate(account, s))
          throw new ApiError(403, "해당 멤버의 제어 권한이 없습니다.");
        if (
          m.revision !== b.revision ||
          typeof b.enabled !== "boolean" ||
          (!guarded && Number(b.enabled) === m.enabled)
        )
          throw collision();
        if (
          typeof b.reason !== "string" ||
          b.reason.trim().length < 2 ||
          (guarded && /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(b.reason)) ||
          b.reason.length > 300
        )
          throw new ApiError(400, "변경 사유는 2~300자로 입력하세요.");
        reason = b.reason.trim();
        target = s.name + " · " + m.name + " (" + m.ip + ":" + m.port + ")";
        sid = s.id;
        mid = m.id;
        detail = {
          member: mid.split("/")[1],
          service: sid.split("/")[1],
          enabled: Number(b.enabled),
          expected: m.enabled,
        };
        if (memberJob) {
          if (device.vendor!=="F5" || !d.f5) throw new ApiError(409, "BIG-IP 테넌트 수집본이 필요합니다.");
          if (!owner && !(account.scope.all || account.scope.devices.includes(d.id)))
            throw new ApiError(403, "장비 전체와 영향 서비스에 대한 권한이 필요합니다.");
          const plan=f5Plan(d,s,m,services,members,account,now);
          if (!plan.allowed) throw new ApiError(409,plan.blockers.join(" "));
          if (Number(b.enabled)!==plan.desired || !s.group || !m.f5Path) throw collision();
          Object.assign(detail, {
            actor:actual.name, reason, revision:link.revision, pool:s.group,
            fullPath:m.f5Path, ip:m.ip, realPort:m.port, expected:plan.expected,
            affected:plan.affected.map(x=>x.split("/")[1]).sort()
          });
          target=d.name+" · Pool "+s.group+" · "+m.f5Path+" ("+m.ip+":"+m.port+
            ") · 영향 가상 서버 "+plan.affected.length+"개";
        } else if (guarded) {
          if (device.vendor !== "Alteon" || (b.scope !== "group" && b.scope !== "real"))
            throw new ApiError(400, "그룹 또는 Real 범위를 선택하세요.");
          if (!owner && !(account.scope.all || account.scope.devices.includes(d.id)))
            throw new ApiError(403, "전체 영향 범위에 대한 장비 권한이 필요합니다.");
          const plan = controlPlan(d, s, m, services, members, b.scope, account, now);
          if (!plan.allowed) throw new ApiError(409, plan.blockers.join(" "));
          if (Number(b.enabled) !== plan.desired) throw collision();
          Object.assign(detail, {
            scope:b.scope, actor:actual.name, reason, revision:link.revision,
            group:s.group, real:m.name, ip:m.ip, realPort:m.port, expected:plan.expected,
            affected:plan.affected.map(id => id.split("/")[1]).sort(),
          });
          target = (b.scope === "real" ? "Real 전체" : "그룹 " + s.group) +
            " · " + target + " · 영향 서비스 " + plan.affected.length + "개";
        } else {
          const block = blockChange(d, m, members);
          if (block) throw new ApiError(409, block);
        }
      }
      const jobId = crypto.randomUUID();
      const job = {
        jobId,
        deviceId: device.id,
        vendor: device.vendor,
        host: device.mgmtIp,
        port: link.port,
        kind: b.kind,
        nonce: b.nonce,
        exp: Math.floor(now / 1000) + 115,
        ...detail,
      };
      const payload = JSON.stringify(job),
        signature = hex(
          new Uint8Array(
            await crypto.subtle.sign(
              "HMAC",
              await key(link.secret),
              enc.encode("request\n" + payload),
            ),
          ),
        );
      const lock = JSON.stringify({ ...job, actorId: actual.id });
      if (enc.encode(JSON.stringify({payload,signature,deviceId:device.id})).length >= 16000)
        throw new ApiError(413, "영향 범위가 PC 승인 요청 한도를 초과합니다.");
      const actions = [
        sql
          .prepare(
            "UPDATE device_links SET job=?,until=? WHERE device_id=? AND revision=? AND until<=? AND secret=?",
          )
          .bind(lock, now + 150000, device.id, link.revision, now, link.secret),
      ];
      actions.push(
        sql
          .prepare(
            "INSERT INTO audits(id,at,actor,actor_id,effective_role,action,target,device_id,service_id,member_id,before,after,reason,result) SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,? WHERE changes()=1",
          )
          .bind(
            jobId,
            at,
            actual.name,
            actual.id,
            account.role,
            change ? (b.enabled ? "실장비 ENA" : "실장비 DIS") : "장비 수집",
            target,
            device.id,
            sid,
            mid,
            change ? (b.enabled ? "DIS" : "ENA") : null,
            change ? (b.enabled ? "ENA" : "DIS") : null,
            reason,
            "waiting",
          ),
      );
      const results = await sql.batch(actions);
      if (!results[0].meta.changes) throw collision();
      return output({ payload, signature, deviceId: device.id, jobId });
    }
    if (b.action !== "finish" || !link.job || link.until < now)
      throw collision();
    const job = JSON.parse(link.job);
    if (job.jobId !== b.jobId || job.actorId !== actual.id) throw collision();
    if (
      typeof b.payload !== "string" ||
      b.payload.length > 1650000 ||
      typeof b.signature !== "string" ||
      !/^[a-f0-9]{64}$/.test(b.signature)
    )
      throw new ApiError(400, "올바른 장비 응답이 필요합니다.");
    const sig = Uint8Array.from(b.signature.match(/../g)!, (s) =>
      parseInt(s, 16),
    );
    if (
      !(await crypto.subtle.verify(
        "HMAC",
        await key(link.secret),
        sig,
        enc.encode("result\n" + b.payload),
      ))
    )
      throw new ApiError(403, "장비 응답 서명이 올바르지 않습니다.");
    const response = JSON.parse(b.payload);
    if (response.jobId !== job.jobId) throw collision();
    let data: Snapshot | null = link.snapshot
      ? JSON.parse(link.snapshot)
      : null;
    let failure: string | null = null,
      checkedAt = link.checkedAt;
    const memberJob = job.kind === "f5-member-v1";
    const guarded = memberJob || job.kind === "alteon-change-v1";
    if (guarded && (device.vendor !== (memberJob ? "F5" : "Alteon") || link.revision !== job.revision ||
        job.host !== device.mgmtIp || job.port !== link.port))
      throw collision();
    if (guarded && data) data.writable = false;
    const readback = guarded && response.ok === true ? snapshot.safeParse(response.snapshot) : null;
    if (guarded && response.ok === true && (!readback?.success || !data || response.writable !== false ||
        (memberJob ? (!!readback.data.f5?.control || !f5Readback(data,readback.data,job)) :
          !activeAlteon(readback.data) || !controlReadback(data,readback.data,job))))
      failure = "변경 후 전체 상태가 예상과 일치하지 않습니다. 재시도 전에 다시 수집하세요.";
    else if (response.ok !== true)
      failure = String(response.error || "장비 요청 실패").slice(0, 300);
    else if (job.kind === "sync" || guarded) {
      if (!guarded && !owner) throw adminOnly();
      const parsed = readback ?? snapshot.safeParse(response.snapshot);
      if (!parsed.success)
        throw new ApiError(
          422,
          "수집 결과의 필수 항목이나 중복된 객체를 확인하세요.",
        );
      const v = parsed.data;
      if (v.f5 && (device.vendor !== "F5" || link.port !== 443 ||
          /f5[\s_.-]*os/i.test(device.name+" "+device.model)))
        throw new ApiError(422, "BIG-IP 테넌트의 등록 주소와 조회 전용 연결을 확인하세요.");
      if (v.alteon && device.vendor !== "Alteon")
        throw new ApiError(422, "Alteon 조회 정보와 등록 벤더가 일치하지 않습니다.");
      const up = v.members.filter(isUp).length;
      const down = v.members.filter(isDown).length;
      const before = new Map(data?.services.map((s) => [s.id, s]));
      const gap = checkedAt ? now - Date.parse(checkedAt) : 0;
      const readings = v.services.map((s) => {
        const prev = before.get(s.id);
        return {
          ...s,
          rx: mbps(s.inBits, prev?.inBits, gap),
          tx: mbps(s.outBits, prev?.outBits, gap),
        };
      });
      // A NetScaler vServer can be bound to multiple groups.
      const distinct = [
        ...new Map(
          readings.map((s) => [
            device.vendor === "NetScaler" ? s.name : s.id,
            s,
          ]),
        ).values(),
      ];
      const total = (field: "current" | "rx" | "tx") =>
        distinct.length && distinct.every((s) => s[field] != null)
          ? distinct.reduce((sum, s) => sum + s[field]!, 0)
          : null;
      const history = [
        ...(data?.history || []),
        {
          at,
          up,
          down,
          role: v.haRole,
          cpu: v.cpu ?? null,
          sessions: total("current"),
          rx: total("rx"),
          tx: total("tx"),
        },
      ].slice(-60);
      data = {
        ...v,
        services: readings,
        history,
        writable: !guarded && response.writable === true &&
          (!v.f5 || v.f5.control === "pool-member-v1") &&
          (device.vendor !== "Alteon" || v.alteon?.control === "approved-v1"),
      };
      checkedAt = at;
    } else {
      if (device.vendor === "Alteon" || data?.f5 || job.kind !== "change") throw collision();
      const m = member.safeParse(response.member);
      const prior = data?.members.find((x) => x.id === job.member);
      if (
        !m.success ||
        !prior ||
        m.data.id !== prior.id ||
        m.data.serviceId !== job.service ||
        m.data.enabled !== job.enabled ||
        prior.enabled !== job.expected
      )
        throw new ApiError(
          409,
          "변경을 검증할 수 없습니다. 장비에서 다시 수집하세요.",
        );
      Object.assign(prior, m.data);
    }
    const result = failure
      ? job.kind === "change" || (guarded && !(response.ok === false && response.sent === false))
        ? "unknown"
        : "failed"
      : "success";
    const encoded = data ? JSON.stringify(data) : null;
    if (encoded && new TextEncoder().encode(encoded).length > 1830000)
      throw new ApiError(
        413,
        "통계 포함 수집본이 너무 큽니다. 장비의 수집 범위를 확인하세요.",
      );
    const res = await sql.batch([
      sql
        .prepare(
          "UPDATE device_links SET snapshot=?,revision=revision+1,job=NULL,until=0,error=?,checked_at=? WHERE device_id=? AND job=? AND revision=? AND until>=?",
        )
        .bind(
          encoded,
          failure,
          checkedAt,
          device.id,
          link.job,
          link.revision,
          now,
        ),
      sql
        .prepare(
          "UPDATE audits SET result=?, reason=reason || ? WHERE id=? AND changes()=1",
        )
        .bind(result, failure ? " · " + failure : "", job.jobId),
    ]);
    if (!res[0].meta.changes) throw collision();
    return output({
      ok: !failure,
      error: failure,
      message:
        job.kind === "sync"
          ? "장비 구성을 수집했습니다."
          : "장비에서 변경된 관리 상태를 확인했습니다.",
    });
  } catch (e) {
    return responseError(e);
  }
}
