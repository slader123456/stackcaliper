# 3. Connect Cursor, Claude Desktop & Windsurf via MCP

StackCaliper runs a public Streamable HTTP MCP endpoint at `https://stackcaliper.ca/mcp`.

```json
{
  "mcpServers": {
    "stackcaliper": {
      "url": "https://stackcaliper.ca/mcp"
    }
  }
}
```

Ask your coding assistant:
- "Call `recommend_model_for_task` for `coding` with 30M input tokens in `CAD` and compare savings against `gpt-4o`."
- "Run `audit_cve_and_eol` with `only_kev=true`."
