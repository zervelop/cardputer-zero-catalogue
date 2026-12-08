addEventListener("fetch", event => event.respondWith(serve(event.request)));
async function serve(req) {
  const incoming = new URL(req.url);
  if (incoming.pathname !== "/v1/index.json" || incoming.search)
    return new Response("Not found", {status:404});
  if (req.method !== "GET" && req.method !== "HEAD")
    return new Response("Method not allowed", {status:405,headers:{"Allow":"GET, HEAD"}});
  try {
    const origin = await fetch("https://hydro-workshop.github.io/cardputer-zero-catalogue/v1/index.json", {method:req.method, redirect:"manual"});
    if (origin.status === 200 && /^application\/json(?:;|$)/i.test(origin.headers.get("Content-Type") || "")) {
      return new Response(origin.body,{headers:{"Content-Type":"application/json","Cache-Control":"no-store","X-Content-Type-Options":"nosniff"}});
    }
    console.warn(JSON.stringify({event:"catalogue_origin_failed",status:origin.status}));
  } catch (error) { console.warn(JSON.stringify({event:"catalogue_origin_unreachable",type:error.name})); }
  return new Response("Catalogue temporarily unavailable", {status:502,headers:{"Cache-Control":"no-store"}});
}
