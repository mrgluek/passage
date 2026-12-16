# Releasing

AGENTS.md has the version bump, changelog and tag steps. This file covers the
keys and the checks around them.

## Tag

Tag from `main` with a signed, annotated tag, and push it:

```
git tag -s v<version> -m "<version>"
git push origin v<version>
```

`release.yml` starts with the `verify` job, and nothing builds or signs until
it passes (`scripts/verify-tag.sh`): the tag must be annotated, signed by a key
in `release/git_allowed_signers` (namespace `git`), and its commit must be on
`main`. The signers file is read from the tagged tree, so this stops unsigned
tags, tags by other keys and commits off `main`; it does not stop someone who
can already push to `main`, which the branch ruleset (signed commits only, no
force push) is for. To change the signing key, add its line to
`release/git_allowed_signers` on `main` first and tag after that.

## Public keys

`release/keys.env` holds the public keys the builds embed:

| Name | Use |
|---|---|
| `PASSAGE_LINK_AUTHOR_KEY` | verifies signed links |
| `PASSAGE_UPDATE_PUBLIC_KEY` | verifies the update manifest (current key) |
| `PASSAGE_UPDATE_NEXT_PUBLIC_KEY` | the key that takes over at a rotation; empty until one is added |

The release workflow and `ci.yml` read this file (`scripts/load-keys.sh`
accepts only these names with empty or 43-character values). They no longer
read repository variables for the keys, and there is no fallback: a change of
a key is a commit on `main`. `PASSAGE_UPDATE_SOURCES` and
`PASSAGE_SIGN_REQUIRED` stay variables.

The app accepts an update manifest signed by any key in its list: the current
key, then the next key if the build has one. A release signed by the current
key verifies in every build.

### Add the next update key

1. On an offline machine: `cd core && go run ./cmd/passage-update-manifest keygen`.
   Keep `PASSAGE_UPDATE_KEY` offline in two places. It never goes to GitHub or
   CI.
2. Put the public half into `PASSAGE_UPDATE_NEXT_PUBLIC_KEY` in
   `release/keys.env`, and release. From then on every installed app that
   updated to this release trusts the next key.
3. Rotate only after most users run that release or a later one: sign the next
   release with the next key (set the `PASSAGE_UPDATE_KEY` secret to it; the
   signing tool accepts either key), then in a later commit make it
   `PASSAGE_UPDATE_PUBLIC_KEY` and make a fresh key the new next one.

## Android APKs

A release has `arm64`, `armv7`, `universal` (arm only) and `x86_64` APKs.
The x86_64 one is a second Gradle run (`-PpassageAbi=x86_64`) with its own
library directory, so check both before publishing:

```
unzip -l passage-<version>-universal.apk | grep lib/      # arm64-v8a, armeabi-v7a only
unzip -l passage-<version>-x86_64.apk | grep lib/         # lib/x86_64 only
```

`update.json` lists `x86_64` next to the other APK targets; older apps ignore
the key. Mirrors that copy the files named in `update.json` pick it up without
a change.

## Antivirus warnings

The release notes are the version's CHANGELOG section. When a detection of
`passage.exe` is known for a release, add this under its `## <version>`:

```
- Windows: some antivirus engines, for example Microsoft Defender
  (`Trojan:Win32/Wacatac.C!ml`, a machine-learning heuristic), may flag
  `passage.exe` because it is new and unsigned. Check the download against
  `SHA256SUMS`, `SHA256SUMS.sig` and the build attestation (README, "Verify
  downloads"). To report a false positive, use the Microsoft Security
  Intelligence file submission page and open an issue with the detection name.
```

## Check a release

```
gh attestation verify <file> --repo mrgluek/passage
```

shows the workflow and commit that built the file. The `attest` job of the
release workflow makes the attestations from the published files, with
`id-token` and `attestations` write access in that job only. README, "Who
builds the files", says what a signature does and does not show and which
builds can be repeated.
