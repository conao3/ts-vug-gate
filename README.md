# vug-gate

A pull request that adds a package to a Nix registry can change what every user of that registry runs. Reviewing it by hand means fetching the source, checking its hash and origin, building it and everything that depends on it, and confirming that the merged commit is the one you inspected. `vug-gate` does that work for each pull request and merges only the inspected commit.

> [!NOTE]
> **Project status**: `vug-gate` is an archived reference. Development has ended and its dependencies are frozen; see [Three Walls I Hit Building vug, a Custom Environment Manager on Nix, in 16 Days](https://s.conao3.com/blog/2026/126d56) for the measured results behind this decision.

Start a local Worker with one command. It answers on `http://localhost:8787` and needs the [runtime bindings](#registration-and-deployment) before it accepts webhooks.

```sh
nix run github:conao3/ts-vug-gate
```

| Step                 | By hand                                   | With `vug-gate`                                                              |
| -------------------- | ----------------------------------------- | ---------------------------------------------------------------------------- |
| Source and origin    | Compare URLs and hashes in the diff       | Verified against `policy/provenance.json`                                    |
| Build                | Build the package locally                 | Built twice on separate runners in the Nix sandbox, with matching NAR hashes |
| Reverse dependencies | Find and rebuild them                     | Rebuilt against the changed package, with proof that they use it             |
| Review               | Read Starlark records                     | Evaluated differences shown in the `vug/merge-policy` check                  |
| Merge                | Trust that the head and base did not move | Merged only when the parents and tree equal the inspected candidate          |

A GitHub App delivers events to a Cloudflare Worker. The Worker reads the pull request and Git objects through the GitHub API, dispatches the managed workflow, and publishes `vug/merge-policy` on the inspected head SHA.

## Development

```sh
nix develop
pnpm install --frozen-lockfile
vp run check
pnpm exec wrangler deploy --dry-run --outdir dist
```

On NixOS, run `steam-run vp run check` in the development shell for the upstream workerd and TypeScript lint binaries. The Cloudflare Vitest plugin runs the tests with workerd and local Durable Object storage. `test/queue-model.test.ts` generates event orders with `fast-check` and checks the queue limits, merge conditions, and eventual merging of the `MergeQueue` state machine against a fake GitHub. `nix run .` starts a local Worker from the Nix package. GitHub must be available and authenticated to dispatch the managed workflow manually.

## Queue and result identity

One SQLite-backed Durable Object coordinates the configured repositories and owns the author and global limits. SQLite-backed Durable Objects and their alarms are available on Workers Free. The single object can update PR records and reserve slots in the same transaction and resume dispatch, cancellation, and check publication after eviction. The defaults are one running and one waiting pull request per author ID and one running pull request globally. A deferred pull request gets a failed check with the deferral reason and becomes eligible when that author's waiting slot opens. A pull request whose head the base branch already contains has nothing to merge: it gets a failed check with that reason, and the Worker neither updates its branch nor dispatches a run until a push adds commits.

The Worker keys a pull request by repository ID and number. It reserves an execution UUID before dispatch and associates the GitHub run ID with the repository, PR, base, head, tree, and policy digest. After a head or base change, it cancels the old run and waits for completion before dispatching the replacement in the same slot. A run dispatched before a redeploy that changed `MANAGEMENT_SHA` is cancelled and dispatched again for the same candidate; a run from another management commit after that reports the mismatch. After an ambiguous dispatch response it looks up the execution UUID in the names of the managed workflow's `workflow_dispatch` runs created since the dispatch, regardless of their commit. The dispatch targets the mutable `MANAGEMENT_REF`, so the run can start at a commit pushed after the dispatch. A run found at a commit other than `MANAGEMENT_SHA` reports the mismatch and releases the slot. Each completed decision stores the `MANAGEMENT_SHA` that produced it; after a redeploy the Worker inspects the candidate again before it merges or accepts approval, even when the policy digest is unchanged. If the Worker cannot confirm a run within 15 minutes of the dispatch, including when run listing fails, it releases the slot. A synchronized candidate returns to the waiting queue for a new execution UUID, including when it replaced the candidate in the expired dispatch. Results from the expired UUID are rejected. GitHub webhook delivery failures can be redelivered from the app's advanced settings.

The callback job uses GitHub Actions OIDC. The Worker validates the issuer, audience, repository ID, workflow and commit, event, run ID, and first attempt, then checks the candidate against the active execution. The Worker reads GitHub again before publishing a successful check. Every published conclusion other than `auto_merge`, or `requires_approval` approved on the current head by a repository administrator or a configured `APPROVER_USER_IDS` maintainer, fails the check. A workflow rerun has a different OIDC attempt. To reconsider a completed candidate after an infrastructure failure, close and reopen its pull request.

Workers Free allows 100,000 Worker requests per day, 10 ms of Worker CPU per invocation and 50 subrequests per invocation. Durable Objects Free allows 100,000 requests and 13,000 GB-s per day. SQLite storage allows 5 million rows read and 100,000 rows written per day and 5 GB total. Polling and refreshing pull requests consume those allowances. Monitor both the Worker and Durable Objects metrics during the sandbox trial. [Worker limits](https://developers.cloudflare.com/workers/platform/limits/) | [Durable Objects pricing](https://developers.cloudflare.com/durable-objects/platform/pricing/)

## Merging

The merge App merges only a pull request whose inspected candidate is current. Before the merge API call the Worker reads the pull request again, requires the head to contain the base, and checks that `refs/pull/<n>/merge` has the parents base and head and the candidate tree. It then publishes `vug/verified-merge-tree` and merges with the head SHA as the expected head. The production branch requires that check from the inspection App in strict mode.

Following the [vug merge checks specification](https://github.com/conao3/rust-vug/blob/master/docs/merge-checks.md), the Worker publishes `vug/verified-merge-tree` on the head after verifying the parents and tree of the test merge commit, and names the test merge commit, its parents, and its tree in the summary. GitHub branch protection does not count a check on the test merge commit: with a successful check only on `refs/pull/<n>/merge`, the merge API refused the pull request with `Required status check "vug/verified-merge-tree" is expected`. GitHub also regenerates the test merge commit with a new SHA for the same base and head. Strict mode closes the gap: after the base advances, GitHub reports the head as behind and refuses the merge even though the head check is still successful. The Worker also fails the previous `vug/verified-merge-tree` run when the base or head changes, when approval is withdrawn, and when merging halts.

The Worker records each merge attempt in Durable Object SQLite and syncs storage before the merge API call. A refusal (405, 409, 422) clears the record. After any other failure, the record stays until the Worker reads the pull request: if it merged, the Worker finds the merge commit from the `merged` issue event and requires one parent equal to the inspected base and the inspected tree. A mismatch, a merged pull request without an identifiable merge commit, or five failed reads sets `merge_halted`. Halting takes effect in the Durable Object immediately: no merge API call runs while `merge_halted` is set. Revoking GitHub checks is asynchronous: later ticks change the `vug/merge-policy` and `vug/verified-merge-tree` runs the Worker still tracks for queued pull requests to failure, one per tick. Completed runs the Worker no longer tracks are not revisited. To resume after investigating, use the [administration endpoints](#administration). After a pull request merges, its `vug/merge-policy` run keeps the decision the merge was based on; the closed pull request does not rewrite it.

## Administration

The Worker serves two administration endpoints when `ACCESS_TEAM_DOMAIN` and `ACCESS_AUD` are set, and returns 404 for them otherwise. Protect the `/admin` path of the Worker hostname with a [Cloudflare Access](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/) self-hosted application whose policy admits only the operators. The Worker verifies the signature, issuer, audience, and expiry of the `Cf-Access-Jwt-Assertion` header itself, so a request that bypasses Access is refused.

| Endpoint             | Effect                                                                                                                                  |
| -------------------- | --------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /admin/state`   | Returns `merge_halted` (repository, pull request, commit, reason, and time `at`), the unresolved `merge_attempt`, and the queue entries |
| `POST /admin/resume` | Clears the halt whose `at` equals the one in the JSON body and publishes the checks of the decided pull requests again                  |

A resume request whose `at` does not match the current halt returns 409, so an operator cannot clear a halt they have not read.

```sh
cloudflared access curl https://<WORKER_HOST>/admin/state
cloudflared access curl https://<WORKER_HOST>/admin/resume -X POST --data '{"at":<AT>}'
```

## Managed workflow

The workflow fetches Git objects into a bare repository. The inspection script materializes regular files under `packages/`, `lib/`, and `recipes/` from the base and candidate into temporary directories and evaluates them with `vug record check-tree --evaluated`. The workflow and policy come from the managed repository, and the workflow fixes vug by commit. The candidate must contain the supplied base. Both trees use the two-layer exception registry. Each `packages/<shard>/<name>/package.star` declares the package's license, visibility, reason, recipe, Nix system, attribute and outputs, and upstream origins. Each `versions/<version>.star` supplies the version, pinned nixpkgs revision, fixed source, dependencies, and patch digests.

The inspection job passes the evaluated records of each changed file to `vug record decide-merge`, then runs `vug record verify-provenance`. A change to `lib/*.star` adds every package whose package or version records load that module, directly or through the files they load, together with the packages `verify-provenance` reports. A `.star` file that no record loads is ignored; a loaded file that cannot be parsed, or whose `load` module is not a plain string literal, counts as loading the module. Editing a custom recipe also selects every package whose base or candidate metadata references that file. These packages are required targets of Checks 1 and 6 to 8, and of Checks 3 to 5 when the diff scope or provenance requires them. On any candidate whose scope and checks pass or require approval, including `repository_change`, it writes the records of these packages and of their build-time reverse dependencies to the `verified-inputs` manifest. Build-time reverse dependencies come from `dependencies.build` of every version record in the base and in the candidate, so an edge the candidate removes still selects the dependant. A plan with more than 12 packages to build, a source other than a fixed `https` URL, or an unreadable record yields an incomplete check. A deleted package with no candidate versions passes Checks 6 and 8 without a build. Check 7 still requires any surviving reverse dependencies to build. Check 2 requires approval for deletion.

The primary job realises every planned package and the repeat job realises the impacted packages again on a separate runner. Before any Nix evaluation, `nixpkgs_rev` must be listed with its archive hash in the trusted `policy/nixpkgs.json`. An unlisted revision leaves the isolated checks incomplete because GitHub serves commits of forks under `NixOS/nixpkgs` URLs. The gate builds every planned version as an overlay in the Nix sandbox. The `nix-package` recipe overrides the nixpkgs attribute with a fixed source and hashed patches. The `unpack-elf` recipe unpacks the fixed source into `out`. Custom `recipes/<file>.nix` recipes receive `pkgs`, `prev`, `patches`, `src`, and `version`, with `prev` set to null for a missing attribute. The inspection job stages custom recipes and patches by SHA-256. Each build verifies the staged bytes and uses restricted Nix evaluation with import-from-derivation disabled. Each job compares the SHA-256 of `nix-store --dump` with the recorded `narHash` of every output.

Check 6 rejects malformed ELF objects. A `PT_INTERP` segment must fit within the file and contain a nonempty, NUL-terminated path to an ELF loader in the output closure. The check models library resolution for each ELF entry point with an interpreter, searching `DT_RUNPATH` or `DT_RPATH` and inherited `DT_RPATH` entries before the loader directory. An empty `DT_RUNPATH` also disables `DT_RPATH`. The check requires each `DT_NEEDED` library to resolve within the closure and each SONAME to resolve to a single file per process. Absolute search paths in ELF files scanned in the outputs must lie within the closure. Check 6 enumerates the entry points under `bin/` and `libexec/`, following symlinked files and directories with cycle detection. An entry that resolves outside the closure or dangles fails the check. It validates ELF interpreters and libraries in the outputs and for symlinked entry points in their closure. Entry names ending in `.so` or containing `.so.` are excluded from executable enumeration. Check 6 runs each enumerated executable with `--version` in the Nix sandbox and requires the sandbox to report running exactly that many. A timeout, a missing loader or library, or a signal fails the smoke run. When no executables are found, the check skips the smoke run and reports that count. The base tree must evaluate and return a JSON report with a `Records` object because its dependency edges are part of the reverse dependency graph. An evaluation error or invalid report stops the inspection.

Check 7 builds each build-time reverse dependency against the overlays of every impacted overlay record with changed version data, metadata, or custom recipe bytes. Changes through a shared `lib/` module count when the evaluated record changes. Versions that share an attribute are tested in separate builds. The overlays apply through the nixpkgs fixpoint at their full attribute paths. Nested package sets with `overrideScope` use it so sibling packages inherit the overlaid inputs. Plain attribute sets use an attribute merge. Check 7 proves each changed overlay record individually. For every record of the dependant, the overlay derivation must appear in the dependant's `nix-store --query --requisites` closure and match the derivation that the impacted package's own check built. Two changed records of one package therefore need two proofs, and a dependant whose `nixpkgs_rev` or system yields another candidate derivation fails the check.

In the repeat job, Check 8 evaluates the derivation of every impacted version and builds it again locally with `nix build --rebuild`. Nix fails the rebuild when the rebuilt output differs from the realised one. Check 8 also requires both jobs to report the same output paths and NAR hashes. A reported realisation, NAR, ABI, or smoke failure fails Check 8. Check 8 requires results from both jobs and confirmation of the local rebuild to pass. The decision job calls `vug record decide-merge` with the inspection and build results. The evaluated difference of the impacted records (source URL and SHA-256, patches, recipe, outputs, and the other fields) is sent with the decision and shown in the details of `vug/merge-policy`. Only the callback job can request OIDC.

To run a smoke check, substitute an already-merged package commit and its parent. This mode produces the decision in the run logs and skips the callback.

```sh
gh workflow run merge-policy.yml -f candidate='{"repo":"<OWNER>/<REPO>","base_sha":"<PARENT_SHA>","head_sha":"<COMMIT_SHA>"}'
```

## Publish the Nix binary cache

For the repository selected by the optional Wrangler binding `PUBLISH_REPO_ID`, the Worker dispatches `publish-cache.yml` after it verifies a merge commit. The workflow verifies that the supplied commit is on the registry's target branch (`master` by default), then evaluates the registry at that commit. An explicit `packages` list selects all public versions of those packages. A `base_sha` selects changed public versions, versions referencing changed patches, and all versions of packages affected by metadata, loaded library, or recipe changes. Supplying only the repository and commit selects every public version.

The workflow builds public, redistributable overlays in the Nix sandbox and checks their output closures against `cache.nixos.org`. It stages the remaining paths as an unsigned, zstd-compressed binary cache in an artifact. This `build` job holds no secrets. The `upload` job evaluates and builds nothing: it accepts a stage that contains only unsigned narinfo files and the NARs they name, drops paths that `cache.nixos.org` serves, verifies the NAR hashes, and signs the narinfo files with the Nix cache key. It uploads NARs before their signed narinfo files, checks existing objects for conflicts, then verifies the cache metadata and every published narinfo through the public URL.

The signature states that the `build` job produced the path. The `upload` job confirms that the staged bytes match their narinfo, and does not repeat the build.

Configure the managed repository secrets `VUG_CACHE_S3_ENDPOINT`, `VUG_CACHE_S3_ACCESS_KEY_ID`, `VUG_CACHE_S3_SECRET_ACCESS_KEY`, and `VUG_CACHE_SIGNING_KEY`. The S3 endpoint can be a bucket-specific HTTPS endpoint or an account endpoint with the bucket as its path. Set repository variables `VUG_CACHE_PUBLIC_URL` to the public cache URL and `VUG_CACHE_PUBLIC_KEY` to the corresponding Nix public key. The signing key and public key use Nix's `NAME:BASE64` format. Clients can configure the public URL as an additional substituter and trust its public key.

To publish specific packages from a commit on `master`, dispatch the workflow with a package list.

```sh
gh workflow run publish-cache.yml -f publish='{"repo":"<OWNER>/<REPO>","sha":"<COMMIT_SHA>","packages":["<PACKAGE>"]}'
```

## Registration and deployment

1. Select the sandbox repository for the first installation. Replace `<APP_HOME_URL>` and `<WEBHOOK_URL>` in a local copy of `github-app.manifest.json`. The webhook path is `/webhook`. Register the inspection App from the manifest, retain its App ID, private key, and webhook secret, and install it on the sandbox repository. To enable automatic squash merging, also register a separate private merge App from `github-app.merge.manifest.json` (with an App ID distinct from `GITHUB_APP_ID`), retain its App ID and private key, and install it on the target repository. The merge App needs write access to pull requests to update a branch that is behind its base.
2. Create a fine-grained GitHub token with Actions write access to the managed repository only. Set the managed repository secret `VUG_RESULT_URL` to the Worker URL with the `/result` path.
3. Set the following runtime bindings in a local Wrangler config used for deploy (`QUEUE` binds the `MergeQueue` Durable Object in `wrangler.jsonc`). Keep the Worker account ID in the environment variable `CLOUDFLARE_ACCOUNT_ID`. Use an authenticated Wrangler session or provide `CLOUDFLARE_API_TOKEN` in that environment.

| Worker binding                                              | Value                                                                                                                         |
| ----------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| `MANAGEMENT_REPO`                                           | Managed repository in owner/repository form                                                                                   |
| `MANAGEMENT_REPOSITORY_ID`                                  | Managed GitHub repository numeric ID as a string                                                                              |
| `MANAGEMENT_REF`                                            | Managed workflow branch, such as `master`                                                                                     |
| `MANAGEMENT_SHA`                                            | Full commit SHA of that branch at deployment                                                                                  |
| `POLICY_DIGEST`                                             | SHA-256 of `policy/provenance.json` at that commit                                                                            |
| `TARGETS`                                                   | JSON array of objects with `repo`, numeric `repo_id`, and numeric `installation_id`                                           |
| `PUBLISH_REPO_ID`                                           | Optional numeric GitHub repository ID as a string to publish after verified merges                                            |
| `MERGE_INSTALLATION`                                        | Optional JSON object with numeric `repo_id`, numeric `installation_id`, and `branch` authorizing automatic merges on one repo |
| `APPROVER_USER_IDS`                                         | Optional JSON array of positive integer GitHub user IDs allowed to approve `requires_approval` pull requests                  |
| `ACCESS_TEAM_DOMAIN`                                        | Optional Cloudflare Access team domain, such as `<TEAM>.cloudflareaccess.com`, enabling the administration endpoints          |
| `ACCESS_AUD`                                                | Audience tag of the Access application, required with `ACCESS_TEAM_DOMAIN`                                                    |
| `RUNNING_PER_AUTHOR`, `WAITING_PER_AUTHOR`, `RUNNING_TOTAL` | Integer queue limits from `1` to `10` (defaults in `wrangler.jsonc`)                                                          |

4. The local secret JSON holds `GITHUB_APP_ID`, `GITHUB_APP_PRIVATE_KEY`, `GITHUB_WEBHOOK_SECRET`, and `GITHUB_ACTIONS_TOKEN`, plus `MERGE_APP_ID` and `MERGE_APP_PRIVATE_KEY` when `MERGE_INSTALLATION` is set. Deploy with `pnpm exec wrangler deploy --config <LOCAL_CONFIG> --secrets-file <LOCAL_SECRET_JSON>`. Recompute `MANAGEMENT_SHA` and `POLICY_DIGEST` when promoting a new managed workflow revision.
5. Confirm GitHub's ping delivery and run the sandbox acceptance procedure before configuring a production target.

A `requires_approval` candidate merges only after an `APPROVED` review on its current head from someone other than the author who has `admin` permission on the repository. A personal repository cannot grant `admin` to a collaborator, so the optional `APPROVER_USER_IDS` binding, a JSON array of numeric GitHub user IDs, also accepts reviews from those users when they have `write`, `maintain`, or `admin` permission. An invalid value fails approval checks.

`TARGETS` controls where the inspection App handles PRs. The optional `MERGE_INSTALLATION` binding authorizes one repository and branch for automatic merging. For observation, register the repository in `TARGETS` and leave it outside `MERGE_INSTALLATION`.

## Sandbox acceptance

1. From a fork of the sandbox, open a PR adding a version under the approved metadata of an existing exception package. Confirm the app's check on that head succeeds only after the managed run succeeds.
2. Open a PR that also modifies a candidate `.github/workflows/` file. Confirm the managed decision rejects it or requires approval and the app's check fails. A passing run from the PR's own workflow is independent of the app's check.
3. For a running PR, push a second head or advance the base. Confirm the old managed run is cancelled and a new run starts in its slot. Observe the exact head SHA on the check and confirm only a run for the current candidate can publish success.
4. Open three PRs by one author and one by another author. With the default limits, check for one running and one waiting from the first author and a deferral on the third. Verify even after webhook redelivery and Durable Object eviction that there is at most one managed run and the author still has only one waiting slot. Check the transition from deferred to waiting when the slot opens.

## Shutdown

1. Remove `vug/merge-policy` and `vug/verified-merge-tree` from the required checks of each target repository. Pull requests there cannot merge once the Worker stops publishing them.
2. Confirm that `GET /admin/state` reports no `merge_attempt`, then suspend the inspection and merge App installations so that no further events arrive.
3. Delete the Worker with `pnpm exec wrangler delete --config <LOCAL_CONFIG>`. This also deletes the Durable Object and its queue.
4. Revoke the fine-grained token used as `GITHUB_ACTIONS_TOKEN`, delete the Apps with their private keys, and delete the secrets of the managed repository.
5. Decide whether clients still use the binary cache. To retire it, remove its substituter and public key from the clients before deleting the bucket and its S3 credentials.
6. Archive the managed repository with `gh repo archive <OWNER>/<REPO>`. An archived repository is read-only, runs no workflows, and accepts no dependency updates.
