# Releasing DyberVPN

This is the maintainer checklist for cutting a release. A release is driven by
pushing a `vX.Y.Z` tag; the workflows do the building, signing with ML-DSA and
publishing. Windows installers are then re-signed locally with the EV
certificate on a YubiKey.

## 1. Prepare the release commit

1. Bump the version everywhere it appears:
   - `Cargo.toml` (`[workspace.package] version`)
   - `desktop/src-tauri/Cargo.toml`, `desktop/src-tauri/tauri.conf.json`
   - `desktop/package.json` and the two `version` entries for the app in `desktop/package-lock.json`
   - the three lockfiles: `cargo update --workspace` in the root and in `desktop/src-tauri`, and
     `cargo update -p dybervpn-protocol -p dybervpn-tunnel -p dybervpn-broker` in `fuzz/`
     (never a bare `cargo update`, which also upgrades dependencies)
   - the version comment in `deploy/install.sh`, and version examples in `docs/deployment.md`
2. Move the `[Unreleased]` entries in `CHANGELOG.md` under a new `[X.Y.Z] - YYYY-MM-DD` heading.
3. Merge to `main` and wait for CI, Security Audit and the crypto verification workflows to pass.

## 2. Tag

```sh
git tag -a vX.Y.Z -m "DyberVPN vX.Y.Z"
git push origin vX.Y.Z
```

The tag starts two workflows:

| Workflow | Publishes |
|---|---|
| Release (`release.yml`) | Linux CLI tarballs (gnu x86_64/aarch64, musl), `SHA256SUMS.txt` and an ML-DSA-65 signature (`*.sig.mldsa`) for each, signed with the `MLDSA_SIGNING_KEY` secret in the `release-signing` environment; the container image `ghcr.io/dyber-pqc/dybervpn` with its rolling tags |
| Desktop Release (`desktop-release.yml`) | `.deb`, `.AppImage`, `.dmg`, and **unsigned** Windows `.exe`/`.msi`, with `SHA256SUMS-desktop.txt` |

## 3. Sign the Windows installers (YubiKey)

The Dyber, Inc. EV code-signing certificate (SSL.com) has its private key in
PIV slot 9A of a YubiKey. The key cannot be exported, so it is not in GitHub;
the Windows installers are rebuilt and signed on the machine the YubiKey is
plugged into, once the Desktop Release workflow has finished.

One-time setup on that machine:

- Rust, Node.js 24 and the Windows build tools (the same as for building the desktop app)
- [Yubico PIV Tool](https://developers.yubico.com/yubico-piv-tool/): `winget install Yubico.PIVTool`
  (provides `libykcs11.dll`, which talks to the YubiKey directly; this works even when
  ActivClient or other middleware owns the card in Windows and `signtool` cannot see the key)
- [jsign](https://github.com/ebourg/jsign/releases) 7.x: save `jsign-<version>.jar` in
  `%USERPROFILE%\tools\jsign\` (or set `JSIGN_JAR`)
- Java 8 or newer (`JAVA_HOME`, Eclipse Temurin, or `java` on `PATH`)
- `gh`, signed in with permission to edit releases

Then, from a clean checkout of the tag:

```powershell
git fetch --tags
git checkout vX.Y.Z
scripts\build-desktop-windows.ps1 -Tag vX.Y.Z
```

The script asks for the YubiKey PIV PIN once (the YubiKey locks it after 3
wrong tries; unlocking needs the PUK). It then:

1. builds the `dybervpn` CLI sidecar and signs it, which also checks the PIN before the long build;
2. runs `tauri build` with [`scripts/windows-sign.ps1`](../scripts/windows-sign.ps1) as the
   signing command, so the app, the sidecar, the uninstaller and both installers are signed;
3. checks every signature (valid, signer `Dyber, Inc.`, timestamped);
4. replaces the `.exe` and `.msi` in the release, rewrites their lines in
   `SHA256SUMS-desktop.txt`, and changes the Windows line of the release notes to signed.

Without `-Tag` it only builds and signs locally. To sign a single file:

```powershell
scripts\windows-sign.ps1 path\to\file.exe
```

Signatures use SHA-256 and an RFC 3161 timestamp from `http://ts.ssl.com`, so
they stay valid after the certificate expires. The certificate itself must be
renewed with SSL.com before it expires (currently March 31, 2027).

macOS needs an Apple Developer ID certificate for Gatekeeper; the SSL.com
certificate does not apply there. Linux packages are not code-signed and are
covered by the checksums.

## 4. Verify the release

- Every asset listed in `SHA256SUMS.txt` and `SHA256SUMS-desktop.txt` matches its checksum.
- `SHA256SUMS.txt.sig.mldsa` and each `*.sig.mldsa` verify against the release public key
  (see [verifying-cryptography.md](verifying-cryptography.md)).
- `dybervpn self-test` passes on the released binaries.
- On Windows, `Get-AuthenticodeSignature` reports `Valid` and signer `Dyber, Inc.` for the
  installers, and the installed `DyberVPN` and `dybervpn` executables.
- The container tags `:X.Y.Z`, `:X.Y`, `:X` and `:latest` point at the same digest
  (`docker buildx imagetools inspect`).
