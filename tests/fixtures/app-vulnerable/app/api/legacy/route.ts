async function handler(req: Request) { return new Response(req.method); }
export { handler as GET, handler as POST };
