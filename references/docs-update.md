# Docs Update Rules — Auth0.Android

## Tracked docs

| Doc | What it covers |
|-----|---------------|
| `README.md` | Installation (Gradle coords), requirements (minSdk 26, Java 17), Auth0 dashboard config, `AndroidManifest.xml` setup, quick-start login/logout, ProGuard rules |
| `EXAMPLES.md` + `examples/` | `EXAMPLES.md` is an index; each feature has its own file under `examples/` — full Kotlin + Java usage for WebAuthProvider, CredentialsManager, SecureCredentialsManager, AuthenticationAPIClient, MFA, DPoP, My Account API, passkeys, bot protection, PAR, SSO |
| `skills/<feature>/SKILL.md` | Agent guidance per feature (`mfa`, `organizations`, `passkeys`, `custom-token-exchange`): minimum version, the working call sequence, gotchas |

Migration guides (`V4_MIGRATION_GUIDE.md`) are not tracked as fixed docs — filename is version-specific, inferred from the target branch at breaking-change time.

## Code-to-docs mapping (library shape)

| When this changes | Update |
|-------------------|--------|
| Public API entry point (`Auth0`, `WebAuthProvider`, `AuthenticationAPIClient`, `CredentialsManager`, `SecureCredentialsManager`, `MyAccountAPIClient`) | `README.md` quick-start, affected files under `examples/` |
| Constructor params or config options on public classes | `README.md` configuration section |
| `AndroidManifest.xml` changes (new activity, intent filter, permission) | `README.md` setup section |
| New authentication flow or major feature | new file under `examples/` with Kotlin + Java sample, linked from `EXAMPLES.md` |
| Public method or class added | usage sample in the relevant file under `examples/` |
| Public method, property, or class removed or renamed | `README.md` + relevant file under `examples/` remove/update references |
| SDK installation coordinates or minSdk/Java requirements changed | `README.md` installation + requirements |
| ProGuard/R8 rules changed | `README.md` ProGuard section |
| Behaviour, API, option, default, or error of a feature that has a skill | `skills/<feature>/SKILL.md`: code sample, Gotchas, and the **Minimum version** line (the release the change ships in) |
| API of a feature that has a skill removed, renamed, or deprecated | `skills/<feature>/SKILL.md`: remove or replace every mention; a skill must never describe an API that no longer exists |

Skills: edit only the affected `skills/<feature>/SKILL.md`. Skip it when the change doesn't alter how the feature is used (refactors, internal fixes, tests). Don't edit `metadata.library_version` by hand; it is set at release. A new skill must be listed in `.shiprc` `files` with the `library_version: {MAJOR}.{MINOR}.{PATCH}` pattern, or the release won't bump it; `SkillsTest` (`auth0/src/test/java/com/auth0/android/SkillsTest.kt`) fails when it is missing.

> Never defer docs to a follow-up PR. A PR that ships a new public method without an entry in the relevant file under `examples/` is incomplete.
