import { sqliteTable, text, integer, real } from 'drizzle-orm/sqlite-core';
export const meta = sqliteTable('meta', { key: text('key').primaryKey(), value: text('value').notNull() });
export const accounts = sqliteTable('accounts', {
 id:text('id').primaryKey(), subjectId:text('subject_id').unique(), email:text('email').notNull().unique(), name:text('name').notNull(), role:text('role').notNull(), scope:text('scope').notNull(), active:integer('active').notNull().default(1), demo:integer('demo').notNull().default(0), createdAt:text('created_at').notNull(),
});
export const devices = sqliteTable('devices', {
 id:text('id').primaryKey(), name:text('name').notNull(), vendor:text('vendor').notNull(), model:text('model').notNull(), version:text('version').notNull(), mgmtIp:text('mgmt_ip').notNull(), zone:text('zone').notNull(), organization:text('organization').notNull(), haRole:text('ha_role').notNull(), status:text('status').notNull(), cpu:integer('cpu'), connections:integer('connections').notNull(), throughput:real('throughput').notNull(), source:text('source').notNull(), lastSeen:text('last_seen').notNull(),
});
export const services = sqliteTable('services', {
 id:text('id').primaryKey(), deviceId:text('device_id').notNull().references(()=>devices.id), name:text('name').notNull(), vip:text('vip').notNull(), port:integer('port').notNull(), protocol:text('protocol').notNull(), algorithm:text('algorithm').notNull(), persistence:text('persistence').notNull(), snat:text('snat').notNull(),
});
export const members = sqliteTable('members', {
 id:text('id').primaryKey(), serviceId:text('service_id').notNull().references(()=>services.id), name:text('name').notNull(), ip:text('ip').notNull(), port:integer('port').notNull(), enabled:integer('enabled').notNull(), health:text('health').notNull(), sessions:integer('sessions').notNull(), revision:integer('revision').notNull().default(1),
});
export const audits = sqliteTable('audits', {
 id:text('id').primaryKey(), at:text('at').notNull(), actor:text('actor').notNull(), actorId:text('actor_id').notNull(), effectiveRole:text('effective_role').notNull(), action:text('action').notNull(), target:text('target').notNull(), deviceId:text('device_id'), serviceId:text('service_id'), memberId:text('member_id'), before:text('before'), after:text('after'), reason:text('reason').notNull(), result:text('result').notNull(),
});

export const links = sqliteTable('device_links', {
  deviceId:text('device_id').primaryKey().references(()=>devices.id),
  secret:text('secret').notNull(), port:integer('port').notNull(),
  revision:integer('revision').notNull().default(0), snapshot:text('snapshot'),
  job:text('job'), until:integer('until').notNull().default(0),
  error:text('error'), checkedAt:text('checked_at'),
});
