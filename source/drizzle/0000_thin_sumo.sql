CREATE TABLE `accounts` (
	`id` text PRIMARY KEY NOT NULL,
	`subject_id` text,
	`email` text NOT NULL,
	`name` text NOT NULL,
	`role` text NOT NULL,
	`scope` text NOT NULL,
	`active` integer DEFAULT 1 NOT NULL,
	`demo` integer DEFAULT 0 NOT NULL,
	`created_at` text NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `accounts_subject_id_unique` ON `accounts` (`subject_id`);--> statement-breakpoint
CREATE UNIQUE INDEX `accounts_email_unique` ON `accounts` (`email`);--> statement-breakpoint
CREATE TABLE `audits` (
	`id` text PRIMARY KEY NOT NULL,
	`at` text NOT NULL,
	`actor` text NOT NULL,
	`actor_id` text NOT NULL,
	`effective_role` text NOT NULL,
	`action` text NOT NULL,
	`target` text NOT NULL,
	`device_id` text,
	`service_id` text,
	`member_id` text,
	`before` text,
	`after` text,
	`reason` text NOT NULL,
	`result` text NOT NULL
);
--> statement-breakpoint
CREATE TABLE `devices` (
	`id` text PRIMARY KEY NOT NULL,
	`name` text NOT NULL,
	`vendor` text NOT NULL,
	`model` text NOT NULL,
	`version` text NOT NULL,
	`mgmt_ip` text NOT NULL,
	`zone` text NOT NULL,
	`organization` text NOT NULL,
	`ha_role` text NOT NULL,
	`status` text NOT NULL,
	`cpu` integer,
	`connections` integer NOT NULL,
	`throughput` real NOT NULL,
	`source` text NOT NULL,
	`last_seen` text NOT NULL
);
--> statement-breakpoint
CREATE TABLE `members` (
	`id` text PRIMARY KEY NOT NULL,
	`service_id` text NOT NULL,
	`name` text NOT NULL,
	`ip` text NOT NULL,
	`port` integer NOT NULL,
	`enabled` integer NOT NULL,
	`health` text NOT NULL,
	`sessions` integer NOT NULL,
	`revision` integer DEFAULT 1 NOT NULL,
	FOREIGN KEY (`service_id`) REFERENCES `services`(`id`) ON UPDATE no action ON DELETE no action
);
--> statement-breakpoint
CREATE TABLE `meta` (
	`key` text PRIMARY KEY NOT NULL,
	`value` text NOT NULL
);
--> statement-breakpoint
CREATE TABLE `services` (
	`id` text PRIMARY KEY NOT NULL,
	`device_id` text NOT NULL,
	`name` text NOT NULL,
	`vip` text NOT NULL,
	`port` integer NOT NULL,
	`protocol` text NOT NULL,
	`algorithm` text NOT NULL,
	`persistence` text NOT NULL,
	`snat` text NOT NULL,
	FOREIGN KEY (`device_id`) REFERENCES `devices`(`id`) ON UPDATE no action ON DELETE no action
);
