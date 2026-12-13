const handle = async (req: Request) => new Response(await req.text());
export const POST = handle;
