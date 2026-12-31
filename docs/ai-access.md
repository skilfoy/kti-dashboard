# AI access: llms.txt, OpenAPI and the MCP server (3.20.0)

Anyone, Sean included, can point their own AI client at the dashboard's public data. The site runs no model for this: the visitor's client does the reasoning, and the site only answers read-only requests.

| Piece | Address | What it is |
| --- | --- | --- |
| llms.txt | /llms.txt | A short map of the site for AI crawlers and clients |
| OpenAPI | /openapi.json | Every public route, parameter and limit |
| MCP server | POST /mcp | Twelve read-only tools over the same routes (api/_mcp.js) |

## How a tool call travels

client -> POST /mcp -> a Vercel function (the existing `api/index.js`, route `mcp`; no new function, so the Hobby plan's twelve-function limit is unchanged) -> GET of the matching public `/api/...` route on the canonical address -> Vercel's CDN (cached 1 to 15 minutes like a browser's request) -> the collector on super2 only on a cache miss.

Consequences:

- **Load on super2.** An MCP call costs super2 what the same request from the site's own page costs, and nothing when the CDN already holds the answer. No model, no Hermes and no new service runs on super2. Search is the expensive route (a Postgres full-text query); the collector's database routes keep 8 slots plus a queue, so a burst of distinct searches waits instead of failing.
- **Nothing can write.** Tools are fixed GETs with validated arguments. The control plane (`/api/admin`) answers only on the project's own `*.vercel.app` hosts and is not reachable from here. The target host is the configured public address, never the request's Host header.
- **Hermes is not involved.** Hermes can act on super2, so the public does not reach it.

## Limits

Per visitor address, per warm function instance (best effort, because instances do not share memory): 60 requests and 20 tool calls a minute; 12 tool calls in flight at once; a request body of 20 KB; a batch of 5 messages; an answer of 60 KB (long lists are shortened and the answer says so). A rate rule in Vercel's firewall on `/mcp` is the hard floor, and is set in the Vercel dashboard, not in this repository.

`TI_PUBLIC_URL` (optional) overrides the address the tools call; the default is the public site.

## Adding a tool

Add an entry to `TOOLS` in `api/_mcp.js` with a strict argument check, add the route to `public/openapi.json` and `public/llms.txt`, and run `node test/mcp_test.js .`.
