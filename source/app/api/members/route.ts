import { context, mutationGuard, ApiError, responseError } from '@/lib/server';
import { canOperate } from '@/lib/policy';
import { members, services, devices } from '@/db/schema';
import { eq } from 'drizzle-orm';
import { env } from 'cloudflare:workers';
export async function POST(request:Request){try{
 mutationGuard(request);const {db,actual,account,preview}=await context(request);const b=await request.json() as Record<string,unknown>;
 if(typeof b.id!=='string'||typeof b.enabled!=='boolean'||!Number.isInteger(b.revision)||typeof b.reason!=='string'||b.reason.trim().length<2||b.reason.length>300) throw new ApiError(400,'대상 서버와 2~300자의 작업 사유를 확인해 주세요.');
 const member=(await db.select().from(members).where(eq(members.id,b.id)))[0];if(!member) throw new ApiError(404,'서버를 찾을 수 없습니다.');
 const service=(await db.select().from(services).where(eq(services.id,member.serviceId)))[0];if(!service||!canOperate(account,service)) throw new ApiError(403,'이 서비스의 서버를 변경할 권한이 없습니다.');
 const device=(await db.select().from(devices).where(eq(devices.id,service.deviceId)))[0];
 if(device.source!=='demo') throw new ApiError(409,'실장비 연동이 완료되지 않았습니다.');if(device.status==='offline') throw new ApiError(409,'연결이 끊긴 장비에서는 작업할 수 없습니다.');
 if(member.revision!==b.revision) throw new ApiError(409,'다른 작업으로 상태가 변경되었습니다. 새로고침 후 다시 확인해 주세요.');
 const next=b.enabled?1:0;if(member.enabled===next) throw new ApiError(409,'이미 요청한 상태입니다.');
 // Atomic compare-and-swap plus audit in one D1 transaction.
 const result=await env.DB!.batch([
 env.DB!.prepare('UPDATE members SET enabled = ?, revision = revision + 1 WHERE id = ? AND revision = ? AND enabled != ?').bind(next,member.id,b.revision,next),
 env.DB!.prepare('INSERT INTO audits (id,at,actor,actor_id,effective_role,action,target,device_id,service_id,member_id,before,after,reason,result) SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,? WHERE changes() = 1').bind(crypto.randomUUID(),new Date().toISOString(),preview?`${actual.name} · ${account.name} 미리보기`:actual.name,actual.id,account.role,next?'서버 ENA':'서버 DIS',`${member.name} (${member.ip}:${member.port})`,device.id,service.id,member.id,member.enabled?'ENA':'DIS',next?'ENA':'DIS',b.reason.trim(),'success'),
 ]);
 if(result[0].meta.changes!==1) throw new ApiError(409,'동시에 다른 작업이 실행되었습니다. 다시 조회해 주세요.');
 const verified=(await db.select().from(members).where(eq(members.id,member.id)))[0];return Response.json({ok:true,member:verified,mode:'demo',message:`데모 서버를 ${next?'활성화':'비활성화'}했습니다.`});
 }catch(e){return responseError(e);}}
