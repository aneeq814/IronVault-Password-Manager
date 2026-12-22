# KeyAnvil Distribution & Packaging Manifests

This folder holds ready-to-use package manager manifests so Windows users can install and update **KeyAnvil** *(formerly IronVault)* through native tools.

## Scoop (Works Today)

Users can install KeyAnvil directly from this repository's Scoop manifest:

```powershell
scoop install https://raw.githubusercontent.com/aneeq814/IronVault-Password-Manager/main/packaging/scoop/keyanvil.json
```

To submit KeyAnvil to the official `scoop-extras` bucket, open a PR adding `packaging/scoop/keyanvil.json` as `bucket/keyanvil.json` in [ScoopInstaller/Extras](https://github.com/ScoopInstaller/Extras).

## Windows Package Manager (WinGet)

Initial `1.6.0` manifests for `aneeq814.KeyAnvil` live in `packaging/winget/`.

1. Fork [microsoft/winget-pkgs](https://github.com/microsoft/winget-pkgs).
2. Copy the three files in `packaging/winget/` to:
   `manifests/a/aneeq814/KeyAnvil/1.2.0/`
3. Validate locally with `winget validate --manifest packaging/winget` and open a PR to `microsoft/winget-pkgs`.
4. Once accepted, add a GitHub Personal Access Token (`public_repo` scope) as repository secret `WINGET_TOKEN` — `.github/workflows/release.yml` will automatically open WinGet update PRs on every future release tag.

## Official Browser Extension Stores

Each GitHub Release builds:
- `KeyAnvil-Browser-Extension-<tag>.zip` — Chromium sideload package (keeps pinned `"key"` matching `jbhaijcndmfbikgfbkbbolahdafegefj` for seamless backward compatibility).
- `KeyAnvil-Browser-Extension-Firefox-<tag>.zip` — Firefox MV3 package with `manifest.firefox.json` promoted to `manifest.json`, ready for [Firefox Add-ons (AMO)](https://addons.mozilla.org/developers/).
- For Chrome Web Store and Microsoft Edge Add-ons submissions, remove the `"key"` field from `manifest.json` before zipping (or add the store-assigned extension ID into KeyAnvil's allowed origins in `Settings → Browser Extension`).
