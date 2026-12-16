# 6. Troubleshooting & FAQ

- **Why did `POST /api/v1/account/alerts` reject my webhook with 400?**
  StackCaliper blocks plain `http://`, `localhost`, `169.254.169.254`, and private LAN IPs to prevent SSRF attacks. Use a public `https://` endpoint.
- **How often does StackCaliper poll live pricing, FX rates, CVEs, and EOL feeds?**
  Every 15 minutes at the Cloudflare edge using conditional `ETag` / `Last-Modified` requests (`304 Not Modified` uses near-zero bandwidth), with archival snapshots committed every 6 hours.
- **How do I subscribe without webhooks?**
  Point any RSS reader to `https://stackcaliper.ca/feed.xml`.
