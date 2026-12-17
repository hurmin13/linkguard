import { readState, responseError } from '@/lib/server';
export const dynamic='force-dynamic';
export async function GET(request:Request){try{return Response.json(await readState(request),{headers:{'Cache-Control':'no-store'}});}catch(e){return responseError(e);}}
