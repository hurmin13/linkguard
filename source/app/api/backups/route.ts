import { getBackups, postBackup } from "@/lib/backup-service";
export const dynamic = "force-dynamic";
export function GET(request: Request) {
  return getBackups(request, false);
}
export function POST(request: Request) {
  return postBackup(request, false);
}
