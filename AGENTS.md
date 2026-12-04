# Working on Post-Quantum Audit MCP

Install Node.js 22 or newer and run `npm ci` in the repository root. Run `npm test` for the CLI and MCP integration tests. Run `npm run eval:agent` for deterministic agent workflow scenarios. For container changes, run `npm run test:docker` with a local Docker engine and Compose to build the image and check the MCP handshake and workspace mount. For a local smoke test, run `node src/cli.js cbom examples/crypto-bom.json`.

- `src/cli.js` is the CLI entry point. `src/server.js` registers MCP tools, resources and prompts. Both adapters call operations from `createCore` in `src/core.js`. Add shared validation, capability policy and execution there. Keep MCP SDK types in the adapter.
- `knowledge/index.json` stores primary sources, the research review date and guide IDs. Each guide has a matching Markdown file. Cite the publisher when changing a technical claim. Distinguish a static declaration, an observed negotiation and a vendor roadmap.
- The bundled client configurations launch a local stdio server. The README documents workspace selection and the explicit opt-in for a live TLS observation. Use the synthetic files in `examples/` for reproducible checks.
- Edit the README or guide Markdown for public documentation changes. Run `npm run docs:build` after editing them or the MCP interface, commit the generated files in `docs/`, and run `npm run docs:check` to check for drift.
- The published [tool catalog](https://matthews-wong.github.io/post-quantum-audit-mcp/mcp-catalog.json) contains input schemas and availability. Use the connected server's tools/list response for the active configuration.
