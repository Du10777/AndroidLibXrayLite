# VK TURN Proxy core — our copy

This folder is a copy of the Go core of the VK TURN Proxy iOS app by Anton Monakhov (anton48), kept in the Tropa fork of AndroidLibXrayLite as our own code. License: GPL-3.0, see `LICENSE` (the author's file, unchanged).

- Source: https://github.com/anton48/vk-turn-proxy-ios
- Commit: 1e58d3c5f2fb9e653111e7a18f2b2820516baaa9 (2026-12-19 07:06:40 UTC, "build 521")
- Taken: `LICENSE`, `go.mod`, `go.sum`, `pkg/` (csqtt, csqtt25, proxy, speedtest, turnbind) and `third_party/speedtest-go` (target of the `replace` in `go.mod`, used by `pkg/speedtest`), with tests and testdata. Not taken: the iOS parts (`VKTurnProxy/` Swift app, `WireGuardBridge/`), `docs/`, `tools/`, CI files.
- Copied on 2026-12-24 with `git archive 1e58d3c LICENSE go.mod go.sum pkg third_party`; byte-identical to the commit.
- Module path stays `github.com/cacggghp/vk-turn-proxy` (as in the author's go.mod), so the imports of the core are unchanged; the library points to this folder with `replace github.com/cacggghp/vk-turn-proxy => ./vkturn` (`../go.mod`, `../tropa_deps.txt`).

Rules:

- Changes of the author are carried over by hand: compare the new upstream commit with the commit above, apply the diff here, update the commit line above.
- Our changes are marked with a `// TROPA:` comment at each changed place, so they can be found and kept when the author's changes are carried over.
