# 6. Troubleshooting & FAQ

- **Why did `POST /api/v1/account/alerts` reject my webhook with 400?**
  StackCaliper blocks plain `http://`, `localhost`, `169.254.169.254`, and private LAN IPs to prevent SSRF attacks. Use a public `https://` endpoint.
- **How often does StackCaliper poll live pricing, FX rates, CVEs, and EOL feeds?**
  Every 15 minutes at the global edge using conditional `ETag` / `Last-Modified` requests (`304 Not Modified` uses near-zero bandwidth), with archival snapshots committed every 6 hours.
- **Which languages does StackCaliper support?**
  12 languages (`en`, `fr`, `es`, `de`, `pt`, `it`, `nl`, `ja`, `ko`, `zh`, `hi`, `ar` with RTL layout) via the top language switcher, `?lang=` query parameter, or `Accept-Language` header.
- **How do I subscribe without webhooks?**
  Point any RSS reader to `https://stackcaliper.ca/feed.xml`.
