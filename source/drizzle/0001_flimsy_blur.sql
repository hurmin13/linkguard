CREATE TABLE `device_links` (
	`device_id` text PRIMARY KEY NOT NULL,
	`secret` text NOT NULL,
	`port` integer NOT NULL,
	`revision` integer DEFAULT 0 NOT NULL,
	`snapshot` text,
	`job` text,
	`until` integer DEFAULT 0 NOT NULL,
	`error` text,
	`checked_at` text,
	FOREIGN KEY (`device_id`) REFERENCES `devices`(`id`) ON UPDATE no action ON DELETE no action
);
