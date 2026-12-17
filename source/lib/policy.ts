import type { Account, Service, Scope } from './types';
export function canViewDevice(a:Pick<Account,'role'|'scope'|'active'>, id:string):boolean { return !!a.active && (a.role==='owner'||a.scope.all||a.scope.devices.includes(id)); }
export function canViewService(a:Pick<Account,'role'|'scope'|'active'>, s:Pick<Service,'id'|'deviceId'>):boolean { return !!a.active && (canViewDevice(a,s.deviceId)||a.scope.services.includes(s.id)); }
export function canOperate(a:Pick<Account,'role'|'scope'|'active'>, s:Pick<Service,'id'|'deviceId'>):boolean { return !!a.active && (a.role==='owner'||a.role==='operator') && canViewService(a,s); }
export function validScope(value:unknown):value is Scope {
 if(!value||typeof value!=='object') return false;const v=value as Scope;
 return typeof v.all==='boolean'&&Array.isArray(v.devices)&&Array.isArray(v.services)&&v.devices.length<=100&&v.services.length<=200&&[...v.devices,...v.services].every(x=>typeof x==='string'&&x.length<100);
}
