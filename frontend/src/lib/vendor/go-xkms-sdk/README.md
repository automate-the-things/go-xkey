# Vendored go-xkms TypeScript SDK files

`ssh-console.ts` and `protocol.ts`, with their tests, are copied
from `sdk/ts/src/` in go-xkms v0.67.0-alpha, the release `go.mod` requires.
The one change: each test file starts with `// @vitest-environment node`,
the environment go-xkms runs them in (this app's default is jsdom, whose
`ArrayBuffer` is not the one `TextEncoder` returns).
go-xkms's TypeScript SDK (`@go-xkms/sdk`) is not published to a registry, and
this repository no longer sits inside the go-xkms tree, so the frontend
cannot alias the SDK source through `../../sdk/ts`.

`SSHConsole.svelte` still imports `@go-xkms/sdk/ssh-console`; `tsconfig.json`
and `vite.config.ts` resolve that path here. When go-xkms publishes the
package, depend on it and delete this directory. When go.mod moves to a newer
go-xkms, copy these files again from that release.
