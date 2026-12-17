import { readState, responseError, ApiError } from "@/lib/server";
import { prometheus, report } from "@/lib/operations";
export const dynamic = "force-dynamic";
export async function GET(request: Request) {
  try {
    const params = new URL(request.url).searchParams;
    const source = params.get("source") ?? "live",
      format = params.get("format") ?? "json";
    if (
      !["demo", "live"].includes(source) ||
      !["json", "prom"].includes(format)
    )
      throw new ApiError(400, "환경 및 형식을 확인하세요.");
    const state = await readState(request);
    const devices = state.devices.filter(
      (d) => (d.source === "demo") === (source === "demo"),
    );
    const allowed = new Set(devices.map((d) => d.id));
    const rows = report({
      ...state,
      devices,
      services: state.services.filter((s) => allowed.has(s.deviceId)),
    });
    const headers = {
      "Cache-Control": "private, no-store",
      "X-Content-Type-Options": "nosniff",
    };
    if (format === "prom")
      return new Response(prometheus(rows), {
        headers: {
          ...headers,
          "Content-Type": "text/plain; version=0.0.4; charset=utf-8",
        },
      });
    return Response.json(
      { source, generatedAt: state.fetchedAt, services: rows },
      { headers },
    );
  } catch (e) {
    return responseError(e);
  }
}
