# External benchmark result: not run (image unavailable)

Attempted 2026-12-10. MCPGuard was not run against the SAF-MCP hackathon server, because the server image could not be obtained.

What was tried:

1. `docker pull ghcr.io/bishnubista/saf-mcp-hackathon:hackathon` (the image named in the hackathon README, docs/setup.md, and image.env, described there as public): `Error response from daemon: error from registry: denied`.
2. Anonymous request for the image manifest at `https://ghcr.io/v2/bishnubista/saf-mcp-hackathon/manifests/hackathon`: HTTP 401.
3. The GitHub repo https://github.com/secure-agentic-framework/saf-mcp-hackathon (last push 2026-06-01, not archived) contains only README.md, docs/, image.env, and run scripts (run-safe/run-unsafe, which set MODE=safe or MODE=unsafe). It does not contain the server source, so the image cannot be rebuilt.

Intended vulnerability: not stated in the repo. The docs say there is "an intentional vulnerability in a demo MCP server" with tools `notes_search` and `fs_read`, and the exercise is to find it and map it to a SAFE-MCP technique. The example call `fs_read {"path": "/opt/flags/flag.txt"}` suggests file access is involved, but that is a guess, so no hit or miss is claimed.

Not done on purpose: logging in to ghcr.io with a personal token. The image is documented as public; if it now needs credentials, that is the publisher's change, and this repo should not depend on the user's token.

If the image becomes available again, the scan would be (isolation flags match the hackathon's own run script):

```bash
uv run mcpguard scan "docker run --rm -i --network none --read-only --mount type=bind,src=./flags,dst=/opt/flags,readonly ghcr.io/bishnubista/saf-mcp-hackathon:hackathon" --target-platform posix
```

Note that `scan --isolate` is not used here: the target is already a container, and `--isolate` only translates `python <script>` targets.
