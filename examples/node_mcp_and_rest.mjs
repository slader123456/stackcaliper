#!/usr/bin/env node
// StackCaliper Node 22+ REST & Streamable HTTP MCP client example (zero dependencies).

const BASE_URL = (process.env.STACKCALIPER_BASE_URL || process.env.STACKCALIPER_URL || "https://stackcaliper.ca").replace(/\/+$/, "");
const API_KEY = (process.env.STACKCALIPER_API_KEY || "").trim();

function buildHeaders() {
  const headers = {
    "Accept": "application/json",
    "Content-Type": "application/json",
    "User-Agent": "StackCaliper-Node-Example/1.5",
  };
  if (API_KEY) {
    headers["Authorization"] = "Bearer " + API_KEY;
  }
  return headers;
}

async function main() {
  if (!API_KEY) {
    throw new Error("Export STACKCALIPER_API_KEY=sc_live_... (free key at https://stackcaliper.ca/account/) before running this client.");
  }
  const query = new URLSearchParams({
    task: "coding",
    input_millions: "30",
    output_millions: "8",
    currency: "CAD",
    lang: "en",
    current_sku: "claude-opus-4-6",
  });
  const recResp = await fetch(BASE_URL + "/api/v1/benchmarks/recommend?" + query.toString(), {
    headers: buildHeaders(),
  });
  if (!recResp.ok) {
    throw new Error("REST request failed: " + recResp.status);
  }
  const recData = await recResp.json();
  const topRec = Array.isArray(recData.recommendations) ? recData.recommendations[0] : null;
  console.log("Recommended Coding Model:", topRec);

  const mcpResp = await fetch(BASE_URL + "/mcp", {
    method: "POST",
    headers: buildHeaders(),
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 42,
      method: "tools/call",
      params: {
        name: "query_sku_diffs",
        arguments: { category: "cloud_ai_pricing" },
      },
    }),
  });
  if (!mcpResp.ok) {
    throw new Error("MCP HTTP request failed: " + mcpResp.status);
  }
  const mcpData = await mcpResp.json();
  if (mcpData.error) {
    throw new Error("MCP tool error: " + JSON.stringify(mcpData.error));
  }
  console.log("MCP Tool Content Count:", (mcpData.result && mcpData.result.content ? mcpData.result.content.length : 0));
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
