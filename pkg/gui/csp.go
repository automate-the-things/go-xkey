// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

//go:build !nogui

package gui

import (
	"net/http"

	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
)

// ContentSecurityPolicy is applied to every response the Wails asset server
// serves for the main application window.
//
// Every part of the window comes from the program itself: 'self' is the asset
// server's own origin. What a directive allows beyond 'self' is there for
// the code its reason names, and for nothing else:
//
//   - default-src 'self' -- the rule for each kind of part that has no
//     directive of its own (workers, media, manifests and prefetches).
//   - script-src 'self' -- the bundle is one module file, and Wails adds its
//     runtime and its bridge as files (/wails/runtime.js and /wails/ipc.js),
//     not as inline scripts. Wails sends results and events to the page
//     through the web view's own script call, which no page policy governs.
//     Neither the bundle nor xterm.js evaluates text as code, so there is no
//     'unsafe-inline' and no 'unsafe-eval'.
//   - style-src 'self' 'unsafe-inline' -- the Svelte components set style
//     attributes, and xterm.js (the SSH console) writes style elements for
//     its colors and its cell size.
//   - img-src 'self' data: -- a page in the API Explorer preview can hold
//     its pictures in itself; a data: address makes no request.
//   - font-src 'self' -- the fonts are files of the bundle.
//   - connect-src 'self' ws://127.0.0.1:* -- the SSH console connects to the
//     WebSocket server that the program opens on the loopback address, on a
//     port the system picks (services.SSHConsoleService).
//   - frame-src 'self' about: data: -- the only <iframe> in the app is the
//     API Explorer response preview (APIExplorer.svelte), which renders
//     untrusted fetched HTML via srcdoc (about:srcdoc). Every other frame
//     source is blocked outright; combined with the iframe's own sandbox
//     policy (see frontend/src/lib/utils/sandboxPolicy.ts) this is defense
//     in depth, not the primary control. A srcdoc document inherits this
//     whole policy, so a previewed answer loads none of the scripts, styles,
//     fonts and pictures that it names on a server.
//   - object-src 'none' -- the app never uses <object>/<embed>/<applet>.
//   - base-uri 'self' -- the app never uses <base>; this prevents a markup
//     injection from retargeting relative asset URLs.
//
// frontend/index.html carries the same policy, for the Vite dev server.
const ContentSecurityPolicy = "default-src 'self'; " +
	"script-src 'self'; " +
	"style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data:; " +
	"font-src 'self'; " +
	"connect-src 'self' ws://127.0.0.1:*; " +
	"frame-src 'self' about: data:; " +
	"object-src 'none'; " +
	"base-uri 'self'"

// cspMiddleware sets ContentSecurityPolicy on every response served by the
// Wails asset server, then delegates to next.
func cspMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", ContentSecurityPolicy)
		next.ServeHTTP(w, r)
	})
}

// cspAssetServerMiddleware adapts cspMiddleware to assetserver.Middleware.
var cspAssetServerMiddleware assetserver.Middleware = cspMiddleware
