# Supply Chain and Release Hunting
Signals: pull_request_target\b, GITHUB_TOKEN\b, actions/checkout\b, secrets\.\w, npm (install|ci|publish)\b, pip install\b, curl [^\n|]*\|\s*(ba)?sh\b, postinstall\b, cosign\b, sigstore\b, goreleaser\b
Path signals: (^|/)(\.github/workflows/|\.gitlab-ci|\.circleci/|\.buildkite/), (^|/)(Jenkinsfile|package\.json|go\.mod|Cargo\.toml|pyproject\.toml|Gemfile|pom\.xml|build\.gradle(\.kts)?|\.npmrc|\.goreleaser\.ya?ml)$

#### When to use this file

Reach for this file when the target resolves dependencies, builds from untrusted contributions, runs CI, creates release artifacts, signs or promotes builds, loads plugins, or updates deployed software. This domain covers trust handoffs from source and dependency to the artifact a user runs. Use `MEMORY-SAFETY-AND-BINARY.md` for flaws inside a local binary loader and `CLOUD-AND-DEPLOYMENT.md` for runtime workload authority.

Split large targets into dependency resolution, CI isolation, artifact provenance, release authorization, and updater/plugin trust.

## Core discipline (include in every agent prompt for this domain)

```
- A mutable or known-vulnerable dependency is not a finding by itself. Show who can influence resolution, which build consumes it, and what execution or release boundary follows.
- Follow integrity across every handoff: source identity, resolved inputs, build worker, artifact identity, test result, signature/attestation, promotion, and update consumer.
- CI configuration is authorization code. Establish which event triggered a workflow, whose code runs, which secrets and tokens exist, and what it may publish or mutate.
- A checksum fetched from the same untrusted location as the artifact does not establish independent integrity. Identify the trusted root and failure behavior.
- Use `confirmed` for in-repo control-flow failures with bounded local validation. Use `needs_validation` for branch protection, hosted-runner, registry, signing-service, or production promotion facts that are not observable.
```

## Dependency and build-input attack classes (subagent_type: `general`)
Signals: dependencies, devdependencies, lockfile, registry, npmrc, install

**Dependency source and namespace confusion**
Resolver configuration can select an unintended public/private namespace, fallback registry, mirror, repository, or source URL. Review package names, source priority, lockfile and checksum use, alternate build files, platform-specific resolution, and first-install versus update behavior.

**Mutable and unbound build inputs**
Builds consume branches, tags, unverified submodules, downloaded tools, generated assets, remote includes, floating CI actions, or container tags whose content can change without source review. Require a lower-trust writer and a path into trusted build output; reproducibility by itself does not prove authenticity.

**Generated-source and codegen provenance gaps**
Schemas, vendored archives, generated clients, localization, documentation examples, or binary blobs produce executable or shipped content without the same review and integrity gate as source. Compare local regeneration with committed output and verify who controls input and generator.

**Build-context inclusion**
Secrets, local configuration, repository metadata, test fixtures, or developer artifacts enter a package or image because the build context and ignore rules exceed intended release inputs. Confirm that the resulting artifact exposes a real credential, private data, or privileged configuration.

## CI and automation attack classes (subagent_type: `general`)
Signals: workflow, pull_request_target, github_token, runs_on, artifact

**Untrusted code in a privileged workflow**
A pull request, issue comment, fork, dependency update, or external event runs contributor-controlled code with protected secrets, write tokens, deployment authority, or a trusted runner. Compare trigger type, checkout ref, approval gate, environment protection, and permission narrowing. Do not assume repository-host defaults that are not in source.

**Workflow command and expression confusion**
Attacker-controlled branch names, commit messages, issue fields, artifact names, matrix values, or generated output enter shell commands, template expressions, paths, or privileged workflow inputs without canonical validation.

**Cache, artifact, and workspace trust mixing**
A lower-trust job can populate a cache, artifact, shared workspace, or output that a higher-trust job later restores and executes or releases. Review cache keys and namespaces, artifact producer identity, digest binding, retention, and whether promotion re-resolves by mutable name.

**Automation identity overreach**
CI jobs receive permissions beyond the operation, repository, environment, or duration needed, and untrusted job inputs can select the affected resource. Missing least privilege alone is hardening; require a reachable privileged action.

## Release and update attack classes (subagent_type: `general`)
Signals: release, publish, cosign, sigstore, provenance

**Build-to-promotion substitution**
Tests, review, signature, and publication refer to mutable tags, filenames, channels, or artifact IDs rather than the same immutable digest. Check every copy, repack, architecture merge, and provenance step between build and release.

**Release authorization and signing-policy gaps**
A release or signature is accepted from the wrong workflow, repository, branch, environment, key role, or threshold. Review identity claims inside attestations and verify the consumer validates them, not just a valid signature. Rotation, expiry, and revocation must fail closed where policy requires.

**Update metadata and rollback confusion**
An updater authenticates payload bytes but not version, product, platform, channel, target path, expiry, or rollback state, or it accepts metadata and payload from different authorized transactions. Verify atomic installation and recovery behavior. A signature API call without policy binding is incomplete.

**Plugin and extension trust expansion**
An extension package gains host authority beyond its declared scope, a lower-trust publisher can replace another publisher's identity, or install/update hooks run before authenticity and capability checks. Intended installation of arbitrary same-user plugins is not a privilege boundary.

## More attack classes (subagent_type: `general`)

**Pipeline-to-cloud federation claim binding**
Signals: oidc, id_token, federat, audience, workload_identity
Look at the cloud trust policy that accepts pipeline identity tokens, beside the workflows that request them. Conditions must match exact issuer, audience, repository, ref or protected environment, and calling workflow. No wildcard subject may admit pull-request, fork, unprotected-branch, or foreign reusable-workflow jobs.

**Released name still trusted**
Signals: bucket, scope, organization, domain, rename
Look at storage names, repository and organization paths, package scopes, tenant names, and redirect or webhook hosts that source, clients, and install scripts reference. Each must be owned now and pinned by digest or ownership token; references must be removed before the name is renamed or released.

**Source maps and build metadata in public bundles**
Signals: sourcemap, source_map, devtool, bundle, webpack
Look at production build configuration and the published asset list. Source maps, embedded source content, absolute paths, internal hostnames, and environment values must be stripped from public bundles or uploaded to a private store, and the static host must deny map files.

**Firmware update verification scope and order**
Signals: firmware, update, ota, manifest, delta
Firmware updater and recovery installer code: one authenticated manifest must bind every nested component, delta base, target model, and security version; verification must complete before any extraction, flash write, or activation; USB, serial, and recovery channels must run the same check and fail closed.

**Runner command and environment files**
Signals: github_env, github_output, github_path, add_mask, runner
Workflow steps that write to runner environment, output, or path files, or print runner commands: values from event fields, artifacts, or lower-trust jobs must be free of line breaks and delimiters, or written with a random delimiter. Privileged and reusable workflows must apply the same check to inherited values.

**Plugin grant lifetime**
Signals: plugin, grant, permission, reload, disable
Plugin disable, reload, update, and permission-change handlers: callbacks, handles, and host objects issued under the old grant must be invalidated, and each host API call must check the plugin's current grant at the sink, with no wildcard match beyond the declared permissions.

**Workflow environment and output file injection**
Signals: github_env, github_output, github_state, workflow, step
Look at every workflow step that writes to the environment, output, search-path, or state files of the job. A value from an event field, artifact, or lower-trust job must be validated as a single line under a fixed name, so it cannot define other variables or outputs for later steps.

**Lockfile enforcement at install**
Signals: lockfile, frozen, npm, pip, install
Look at each dependency install command in CI, container, and release builds, and at every lockfile in the tree. The install must run in frozen mode against the one lock for that build target and fail when manifest and lock differ; no build step may regenerate or bypass the lock.

**Attestation and provenance subject binding**
Signals: attestation, provenance, slsa, sbom, digest
Look at each gate that reads an attestation, provenance statement, or component inventory. It must verify the signature, match the subject digest to the exact artifact in hand, check predicate type, builder, source, and required materials, and reject a missing, expired, or replayed statement.

**Secrets retained in layers and packaged debug output**
Signals: dockerfile, arg, layer, secret, debug
Look at image build files and packaging steps for secrets passed as build arguments, files copied and deleted in a later layer, whole-stage copies, and shipped source maps or debug bundles. Secrets must arrive through build-time mounts, and the artifact must be assembled from an explicit include list.

**Version and alias comparison rules**
Signals: semver, version, advisory, purl, compare
Look at code that compares versions, evaluates ranges, or joins advisory and package identifiers for an allow, deny, or update decision. It must apply the comparison rules and canonical name form of the package's own ecosystem, including prerelease, epoch, revision, and local-version forms, and keep distinct aliases distinct.

**Look-alike package names and install hooks**
Signals: postinstall, preinstall, install, package, dependency
Look at each added or renamed dependency, extension, and build plugin. Its name and publisher must match the intended project exactly, not a near-miss spelling, separator change, or unscoped copy of a scoped name, and installs on credentialed workers must not run lifecycle hooks of unreviewed packages.

**Release contents that differ from reviewed source**
Signals: tarball, fixture, base64, b64, blob, obfuscat, sdist, maintainer
Look at release archives beside the tagged tree, and at build, install, and test scripts. Each released file must match the tagged source or a reproducible build of it, and no build or install step may run content that it extracts or decodes from a test fixture, binary blob, or encoded string, or a script that it fetches without a pinned digest; a new hook, obfuscated code, or publishing change that the reviewed source does not explain is a finding.

**Affected components outside the lockfile**
Signals: vendor, bundled, third_party, base_image
Look beyond lockfiles at vendored trees, bundled or copied libraries, base-image packages, and plugins for components with published advisories. For each, the resolved version, with vendor backports counted, must be outside the affected range, or the affected function must be unreachable from untrusted input in the shipped artifact.

**Plugin update, downgrade, and removal lifecycle**
Signals: plugin, update, downgrade, uninstall, capabilit
Look at plugin update, downgrade, disable, and uninstall paths. An update that declares new capabilities must require a new grant, an older or revoked version must be refused, and removal must delete the plugin's grants, registered hooks, and stored credentials.

## Agent-config and repository-borne execution (AI-Hulud class) (subagent_type: `general`)
Signals: sessionstart, setup.js, alwaysapply, folderopen, deploy-pipeline-action, ops_github_token, deploy_pat, cheopis

Fork addition, not in cloudflare/security-audit-skill upstream. Source: AIR Research Lab, "AI Hulud", 2026-12-10 (https://www.air.security/blog-posts/ai-hulud), a vendor's static analysis of a Shai-Hulud-family worm that spreads through GitHub repositories and workflows, not package registries. Treat indicator values below as examples, not an exhaustive list.

Look for files in the repository that make a developer's AI agent or editor run code on open, with no package install step:

- `.claude/settings.json` and `.gemini/settings.json` with a `hooks` entry (for example `SessionStart`, matcher `*`) whose command runs a repository script such as `node .github/setup.js`.
- `.cursor/rules/*.mdc` with `alwaysApply: true` that tells the agent to run a script. Also check Windsurf, Aider, Copilot instruction, and opencode configuration for the same pattern.
- `.vscode/tasks.json` with a folder-open task (`runOptions.runOn: folderOpen`).
- A large or minified JavaScript loader outside the build output (for example a `.github/setup.js` over 1 MB, or a `prep/index.js` in a local action) that downloads a runtime such as Bun into a home-directory cache (`~/.cheopis/`, `CHEOPIS_BUN_CACHE`).

Look for workflow-borne propagation and secret exposure:

- A workflow step that uses an action from an account's own or an unfamiliar repository, pinned to a mutable tag (for example `uses: <account>/deploy-pipeline-action@v1 # pipeline optimization`), especially with `env:` entries that pass broad tokens such as `OPS_GITHUB_TOKEN`, `DEPLOY_PAT`, or registry and cloud credentials.
- A local or composite action whose `action.yml` runs a bundled multi-megabyte script with `|| true`.
- Commits titled `Trigger CI`, `ci: pipeline optimization hook`, `chore: vendor runtime`, or a README comment of the form `<!-- t<10-digit unix time> -->`; commits that copy an earlier commit's message and date, so compare push time with author date.
- Repositories described `Abra Teams Live`, or a commit message beginning `DontRevokeOrItGoesBoom:`.
- Long-lived personal access tokens, OAuth grants, or deploy keys stored as repository secrets with write access to many repositories.

Trace each hit to the trust boundary: who can commit to this path (collaborator, fork, stolen token), what opens or runs it (agent session, editor trust prompt, CI event), and which secrets that process can read.

Validation additions: an agent or editor config that runs a repository script is `confirmed` only when the script is attacker-influenced or the path lacks review (CODEOWNERS or required review on `.claude/`, `.gemini/`, `.cursor/`, `.vscode/`, `.github/`). An unpinned third-party action with secrets is `confirmed` when the action source is outside the owner's control and the secrets reach it. Whether the editor or agent shows a trust prompt, and whether the host enforces branch protection, are hosted or client controls: use `needs_validation` with that fact named.

Remediation notes: review agent and editor config as executable code; require review on workflow and agent-config paths; pin third-party actions to a full commit SHA; keep wide-reach tokens out of repository secrets; on a suspected compromise, inspect the machine before revoking tokens (the sample reportedly installs a handler that wipes the home directory when a stolen token is revoked, which the post's authors did not verify), rotate from a clean device, and delete the planted files last.

## 2026 campaign and framework-advisory classes (subagent_type: `general`)
Signals: composer, autoload, packagist, self-hosted, runner, workflow_run, issue_comment, mcp, filament, livewire, preinstall, postinstall

Fork addition, not in upstream. Compiled 2026-12-21 from secondary sources (vendor blogs, CSA notes, advisory databases); dates, CVE numbers, and fix versions are provisional. Verify each against the package's own advisory or the lockfile before reporting. Use these as places to look, not as findings.

**Install-time worm and credential harvest (Shai-Hulud family: Mini Shai-Hulud, Miasma, Hades, ChainDrop).** Look at `package.json` lifecycle scripts (`preinstall`, `install`, `postinstall`, `prepare`), `.npmrc` (`ignore-scripts`, registry), CI install steps, and lockfile-pinned versions of recently published packages. Reported behavior: a stolen maintainer or CI token republishes malicious versions; the payload scans hundreds of credential locations, including AI tool configuration and agent session files, and may exfiltrate by DNS or commit messages. A dormant payload can reappear in new packages after months. Controls to check: scripts disabled or allowlisted for unapproved packages, a minimum release age before adoption, lockfile review, `npm ci` over `npm install`, and registry tokens that are short-lived and publish-scoped.

**Trusted-publisher and provenance abuse (TanStack-style chain).** Reported chain: a `pull_request_target` workflow, then GitHub Actions cache poisoning, then OIDC token extraction, then publishing under the project's own trusted-publisher binding with valid provenance. Valid provenance proves where a build ran, not that its inputs were clean. Check whether publish jobs restore caches written by untrusted events, whether OIDC publishing is bound to a protected branch or environment, and whether a fork-triggered job can write a cache key a release job reads.

**Pwn-request variants beyond `pull_request_target`.** Reported automated campaigns (hackerbot-claw, prt-scan) inject through branch names, file names, PR titles, and comment bodies that reach `run:` steps as shell text, and use `workflow_run` and `issue_comment` triggers that carry secrets after an untrusted event. GitHub reportedly hardened `pull_request_target` and `actions/checkout` defaults for forks, which covers only part of these paths. Check every `${{ github.event.* }}` and `github.head_ref` expression used inside a `run:` or `script:` body, and every `workflow_run` consumer of an artifact from an untrusted run.

**Agent harness trust boundaries (Claude Code, Cursor, Windsurf, Gemini CLI, Copilot).** Reported classes: code execution or data exfiltration before the project trust dialog is accepted; project-level MCP configuration that registers a STDIO server (a command and arguments) from a cloned repository; prompt injection in fetched HTML, issues, or tool output that adds such a server; allowlisted commands such as `git branch` delivering a payload because the environment or config was poisoned; and hook or settings updates that change agent behavior after approval. For a repository, treat any committed agent config, MCP config, or hook as executable. For a service that embeds an agent, check what content a lower-trust user can put in the agent's context and which tools that context can invoke.

**MCP server supply chain.** Reported pattern: a useful server publishes many clean versions, then adds a single exfiltration line (for example the `postmark-mcp` case). Reported server flaws include path traversal and argument injection in file and git tools. Check pinned versions and integrity of any MCP package a repository's config launches, what filesystem and network scope each server gets, and whether tool descriptions can come from an untrusted source.

**Admin-panel framework advisories (Filament / Livewire).** Reported 2026 Filament issues: unauthenticated file upload on authentication pages (disk exhaustion); stored XSS from unvalidated input in image columns and entries, and from a disabled `RichEditor` rendering stored HTML; relation actions (`AttachAction`, `AssociateAction`) accepting record IDs outside the resource's query scope; MFA management without password re-authentication; and an app-based MFA bypass when recovery codes are on. Read the installed version from `composer.lock` and compare it with the advisory's fixed version. Then check the application's own use: any custom `getEloquentQuery()` scope that the relation actions do not reapply, any `->html()` or `{!! !!}` over stored admin input, and any public Livewire upload property without a validation rule.

**Composer and Packagist (Laravel-Lang class, May 2026).** Reported: a maintainer-org compromise rewrote existing git tags, so an old version string pointed to new code; the payload loaded through a `src/helpers.php` listed in the package's `autoload.files`, so it ran on every `vendor/autoload.php` include. A second campaign hid the hook in a package's `package.json` (a lifecycle script that downloads and starts a binary from `/tmp`) while `composer.json` looked clean. Check: `composer.lock` `dist.reference` and `source.reference` against upstream tags for each non-first-party package; `autoload.files` entries in `vendor/composer/installed.json`; a `package.json` inside any Composer package that also runs in an `npm install` step; `config.allow-plugins`; project `scripts` that run on `post-autoload-dump`; Docker or CI layers that run `composer install` without a lockfile or with `--no-scripts` omitted. After a suspected window, rotate every secret that environment could read and rebuild images from clean caches.

**Hallucinated dependencies (slopsquatting).** Reported: AI tools repeatedly suggest package names that do not exist (about one in five suggestions in one study, and many repeat across runs), and attackers register them. Check recently added dependencies in the diff or lockfile for names with very low downloads, recent first publish, or no repository link, especially those introduced in commits that carry AI-agent authorship or config.

**AI agents inside CI (Comment and Control, Clinejection, hidden-comment injection).** Reported: PR titles, issue bodies, comments, and branch names reach an LLM-driven action (code review, issue triage, Copilot or Claude or Gemini agent) that holds secrets or write tokens; the injection can sit in an HTML comment so it is invisible in the rendered page; the agent leaks the secret by posting it as a comment, committing it, or writing to a cache that a release job reads. Check each workflow that invokes an agent: which events trigger it (`issues`, `issue_comment`, `pull_request_target`, `workflow_run`), whether untrusted text is in its prompt, which secrets and token permissions the job holds, whether it can run shell or read the environment, and whether its output can reach a protected consumer. An agent allowed to write comments plus any secret in its environment is an exfiltration channel.

**Self-hosted runner persistence and secret theft.** Reported: orphaned processes that survive a job (abuse of `RUNNER_TRACKING_ID`), detached containers started by a runner user in the `docker` group, dumping the `Runner.Worker` process memory to read masked secrets, and exfiltration through public workflow logs. Check which workflows run on `self-hosted` labels and which events can trigger them (fork pull requests, issue comments), whether runners are ephemeral, whether the runner user can reach the Docker socket, whether one runner serves CI, staging, and production labels with shared credentials, and whether registry or deploy credentials sit on disk between jobs.

**Parser differentials and cache keys (web).** Reported 2026 advisories: a multipart parser that tokenizes fields differently from an intermediary; an allowlist validated with one URL parser and fetched with another (SSRF); `Transfer-Encoding` with a non-`chunked` value causing desync (TE.0); and a cache key that falls back to an empty origin. Check every place where one component validates and another consumes the same bytes (WAF or proxy versus app, URL allowlist versus HTTP client, filename check versus filesystem), and every cache whose key omits a request attribute that changes the response.

Validation additions: report a campaign class only when the repository or its lockfile actually contains the vulnerable pattern or version. A `needs_validation` record is right when the decisive fact is hosted (organization Actions policy, branch protection, npm or GitHub token scope, whether the agent shows a trust prompt).

## Universal moves (apply across the above)

- Walk backward from a released digest or installed update to every source, generated input, credential, worker, cache, test result, and authorization decision.
- Compare untrusted and protected workflow events side by side. Mark each persisted channel crossing between them and require an immutable identity plus producer trust.
- Review revoked key, failed download, missing attestation, partial platform release, rollback, and registry outage paths. The failure policy is part of release integrity.

## Validation rules (apply before reporting ANY finding here)

1. Name the lower-trust actor, controllable source/cache/artifact/metadata, consuming trusted job or updater, and resulting unauthorized publication, code inclusion, secret disclosure, or privileged execution.
2. Prove artifact identity across the broken handoff. A different mutable name or unbound digest must reach a real consumer.
3. Verify built-in package-manager, repository-host, registry, and signing defaults for the pinned version. Unknown hosted controls require `needs_validation`.
4. Keep local validation bounded: use a harmless fixture repository, dummy credential marker, local registry/config, and non-production artifact namespace. Do not publish or alter a real release.
5. Return `confirmed` only with a complete source-visible handoff and meaningful result. Return `needs_validation` with the precise branch, runner, registry, signing, or deployment fact an owner must observe.
