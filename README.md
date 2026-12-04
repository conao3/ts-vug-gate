# vug gate

vug gate runs the merge-policy checks for package pull requests and publishes `vug/merge-policy` on the inspected head SHA. A GitHub App delivers events to a Cloudflare Worker. The Worker reads the pull request and Git objects through the GitHub API and dispatches the managed workflow.

## Development

```sh
nix develop
pnpm install --frozen-lockfile
vp run check
pnpm exec wrangler deploy --dry-run --outdir dist
```

On NixOS, run `steam-run vp run check` in the development shell for the upstream workerd and TypeScript lint binaries. The Cloudflare Vitest plugin runs the tests with workerd and local Durable Object storage. `nix run .` starts a local Worker from the Nix package. GitHub must be available and authenticated to dispatch the managed workflow manually.

## Queue and result identity

One SQLite-backed Durable Object coordinates the configured repositories and owns the author and global limits. SQLite-backed Durable Objects and their alarms are available on Workers Free. The single object can update PR records and reserve slots in the same transaction and resume dispatch, cancellation, and check publication after eviction. The defaults are one running and one waiting pull request per author ID and one running pull request globally. A deferred pull request gets a failed check with the deferral reason and becomes eligible when that author's waiting slot opens.

The Worker keys a pull request by repository ID and number. It reserves an execution UUID before dispatch and associates the GitHub run ID with the repository, PR, base, head, tree, and policy digest. After a head or base change, it cancels the old run and waits for completion before dispatching the replacement in the same slot. A run dispatched before a redeploy that changed `MANAGEMENT_SHA` is cancelled and dispatched again for the same candidate; a run from another management commit after that reports the mismatch. After an ambiguous dispatch response it looks up the execution UUID in the names of the managed workflow's `workflow_dispatch` runs created since the dispatch, whatever commit they ran at: the dispatch targets the mutable `MANAGEMENT_REF`, so the run can start at a commit pushed after the dispatch. A run found at a commit other than `MANAGEMENT_SHA` reports the mismatch and releases the slot. Each completed decision stores the `MANAGEMENT_SHA` that produced it; after a redeploy the Worker inspects the candidate again before it merges or accepts approval, even when the policy digest is unchanged. The slot stays reserved until GitHub exposes the run or an operator can establish that the dispatch failed. GitHub webhook delivery failures can be redelivered from the app's advanced settings.

The callback job uses GitHub Actions OIDC. The Worker validates the issuer, audience, repository ID, workflow and commit, event, run ID, and first attempt, then checks the candidate against the active execution. The Worker reads GitHub again before publishing a successful check. Every published conclusion other than `auto_merge` fails the check. A workflow rerun has a different OIDC attempt. To reconsider a completed candidate after an infrastructure failure, close and reopen its pull request.

Workers Free allows 100,000 Worker requests per day, 10 ms of Worker CPU per invocation and 50 subrequests per invocation. Durable Objects Free allows 100,000 requests and 13,000 GB-s per day. SQLite storage allows 5 million rows read and 100,000 rows written per day and 5 GB total. Polling and refreshing pull requests consume those allowances. Monitor both the Worker and Durable Objects metrics during the sandbox trial. [Worker limits](https://developers.cloudflare.com/workers/platform/limits/) | [Durable Objects pricing](https://developers.cloudflare.com/durable-objects/platform/pricing/)

## Merging

The merge App merges only a pull request whose inspected candidate is current. Before the merge API call the Worker reads the pull request again, requires the head to contain the base, and checks that `refs/pull/<n>/merge` has the parents base and head and the candidate tree. It then publishes `vug/verified-merge-tree` and merges with the head SHA as the expected head. The production branch requires that check from the inspection App in strict mode.

As SPEC.md specifies, the Worker publishes `vug/verified-merge-tree` on the head after verifying the parents and tree of the test merge commit, and names the test merge commit, its parents, and its tree in the summary. GitHub branch protection does not count a check on the test merge commit: with a successful check only on `refs/pull/<n>/merge`, the merge API refused the pull request with `Required status check "vug/verified-merge-tree" is expected`. GitHub also regenerates the test merge commit with a new SHA for the same base and head. Strict mode closes the gap: after the base advances, GitHub reports the head as behind and refuses the merge even though the head check is still successful. The Worker also fails the previous `vug/verified-merge-tree` run when the base or head changes, when approval is withdrawn, and when merging halts.

The Worker records each merge attempt in Durable Object SQLite and syncs storage before the merge API call. A refusal (405, 409, 422) clears the record. After any other failure, the record stays until the Worker reads the pull request: if it merged, the Worker finds the merge commit from the `merged` issue event and requires one parent equal to the inspected base and the inspected tree. A mismatch, a merged pull request without an identifiable merge commit, or five failed reads sets `merge_halted`. Halting takes effect in the Durable Object immediately: no merge API call runs while `merge_halted` is set. Revoking GitHub checks is asynchronous: later ticks change the `vug/merge-policy` and `vug/verified-merge-tree` runs the Worker still tracks for queued pull requests to failure, one per tick. Completed runs the Worker no longer tracks are not revisited. To resume after investigating, delete the `merge_halted` row from the `state` table of the Durable Object.

## Managed workflow

The workflow fetches Git objects into a bare repository. The inspection script materializes the base and candidate `packages/` and `lib/` Starlark files into temporary directories and evaluates them with `vug record check-tree --evaluated`. The workflow and policy come from the managed repository, and the workflow fixes vug by commit. The candidate must contain the supplied base.

The inspection job passes the evaluated records of each changed file to `vug record decide-merge`, then runs `vug record verify-provenance`. A change to `lib/*.star` adds every package whose package or version records load that module, directly or through the files they load, together with the packages `verify-provenance` reports. A `.star` file that no record loads is ignored; a loaded file that cannot be parsed, or whose `load` module is not a plain string literal, counts as loading the module. These packages are required targets of checks 1 and 6 to 8, and of checks 3 to 5 when `verify-provenance` inspects them. On any candidate whose scope and checks pass or require approval, including `repository_change`, it writes the records of these packages and of their build-time reverse dependencies to the `verified-inputs` manifest. Build-time reverse dependencies come from `dependencies.build` of every version record in the base and in the candidate, so an edge the candidate removes still selects the dependant. A plan over 12 packages, an overlay with a source other than a fixed `https` URL, or a record the plan cannot read yields an incomplete check.

The primary job realises every planned package and the repeat job realises the impacted packages again on a separate runner. Before any Nix evaluation, `nixpkgs_rev` must be listed with its archive hash in the trusted `policy/nixpkgs.json`; any other revision leaves the isolated checks incomplete, because GitHub serves commits of forks under `NixOS/nixpkgs` URLs. A `nix-output` record is evaluated from `github:NixOS/nixpkgs/<nixpkgs_rev>?narHash=<hash>` and realised only by substitution from `cache.nixos.org` with signatures required, import-from-derivation disabled, and no local builds. `scripts/realise.nix` and `scripts/smoke.nix` read candidate data only as JSON. An `overlay` record is built in the Nix sandbox from its fixed source and hashed patches: `nix-package` overrides the nixpkgs attribute, and `unpack-elf` unpacks the source into `out`. Each job compares the SHA-256 of `nix-store --dump` with the recorded `narHash` of every output. Check 6 then resolves each executable as one process: `PT_INTERP`, every `DT_NEEDED` through `RUNPATH` or inherited `RPATH`, and the loader directory must resolve inside the output closure, absolute search paths must lie inside the closure, and each SONAME must resolve to one file. An ELF object that cannot be parsed fails the check. Check 6 also runs every executable file under `bin/` and `libexec/`, nested directories included, with `--version` in the Nix sandbox; a timeout, a missing loader or library, or a signal fails it. An output with no executables passes and the check details say so. Check 7 builds each build-time reverse dependency against the overlays of every impacted overlay record whose evaluated value changed, including changes through a shared `lib/` module. The overlays apply through the nixpkgs fixpoint at their full attribute path, so dependants receive the candidate inputs. Check 7 passes only when every candidate derivation is in the derivation closure of each dependant and every dependant passes. Check 8 rebuilds locally built outputs with `--rebuild` in the repeat job and requires both jobs to produce the same output paths and NAR hashes. A realisation, NAR, or ABI failure fails the check and rejects the candidate; a job that does not report a result leaves the check incomplete. The decision job calls `vug record decide-merge` with the inspection and build results. The evaluated difference of the impacted records (source URL and SHA-256, patches, recipe, outputs, and the other fields) is sent with the decision and shown in the details of `vug/merge-policy`. Only the callback job can request OIDC.

To run a smoke check, substitute an already-merged package commit and its parent. This mode produces the decision in the run logs and skips the callback.

```sh
gh workflow run merge-policy.yml -f candidate='{"repo":"<OWNER>/<REPO>","base_sha":"<PARENT_SHA>","head_sha":"<COMMIT_SHA>"}'
```

## Registration and deployment

1. Select the sandbox repository for the first installation. Replace `<APP_HOME_URL>` and `<WEBHOOK_URL>` in a local copy of `github-app.manifest.json`. The webhook path is `/webhook`. Register the app from the manifest, retain its private key and webhook secret, and install it on the sandbox repository.
2. Create a fine-grained GitHub token with Actions write access to the managed repository only. Set the managed repository secret `VUG_RESULT_URL` to the Worker URL with the `/result` path.
3. Set the following runtime bindings in a local Wrangler config used for deploy. Keep the Worker account ID in the environment variable `CLOUDFLARE_ACCOUNT_ID`. Use an authenticated Wrangler session or provide `CLOUDFLARE_API_TOKEN` in that environment.

| Worker binding                                              | Value                                                                               |
| ----------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| `MANAGEMENT_REPO`                                           | Managed repository in owner/repository form                                         |
| `MANAGEMENT_REPOSITORY_ID`                                  | Managed GitHub repository numeric ID as a string                                    |
| `MANAGEMENT_REF`                                            | Managed workflow branch, such as `master`                                           |
| `MANAGEMENT_SHA`                                            | Full commit SHA of that branch at deployment                                        |
| `POLICY_DIGEST`                                             | SHA-256 of `policy/provenance.json` at that commit                                  |
| `TARGETS`                                                   | JSON array of objects with `repo`, numeric `repo_id`, and numeric `installation_id` |
| `RUNNING_PER_AUTHOR`, `WAITING_PER_AUTHOR`, `RUNNING_TOTAL` | The queue limits in `wrangler.jsonc`                                                |

4. The local secret JSON holds `GITHUB_APP_ID`, `GITHUB_APP_PRIVATE_KEY`, `GITHUB_WEBHOOK_SECRET`, and `GITHUB_ACTIONS_TOKEN`. Deploy with `pnpm exec wrangler deploy --config <LOCAL_CONFIG> --secrets-file <LOCAL_SECRET_JSON>`. Recompute the workflow SHA and policy digest when promoting a new managed workflow revision.
5. Confirm GitHub's ping delivery and run the sandbox acceptance procedure before configuring a production target.

A `requires_approval` candidate merges only after an `APPROVED` review on its current head from someone other than the author who has `admin` permission on the repository. A personal repository cannot grant `admin` to a collaborator, so the optional `APPROVER_USER_IDS` binding, a JSON array of numeric GitHub user IDs, also accepts reviews from those users when they have `write`, `maintain`, or `admin` permission. An invalid value fails approval checks.

`TARGETS` controls where the inspection App handles PRs. The optional `MERGE_INSTALLATION` binding authorizes one repository and branch for automatic merging. For observation, register the repository in `TARGETS` and leave it outside `MERGE_INSTALLATION`.

## Sandbox acceptance

1. From a fork of the sandbox, open a PR adding a `nix-output` version record for an existing package. Confirm the app's check on that head succeeds only after the managed run succeeds.
2. Open a PR that also modifies a candidate `.github/workflows/` file. Confirm the managed decision rejects it or requires approval and the app's check fails. A passing run from the PR's own workflow is independent of the app's check.
3. For a running PR, push a second head or advance the base. Confirm the old managed run is cancelled and a new run starts in its slot. Observe the exact head SHA on the check and confirm only a run for the current candidate can publish success.
4. Open three PRs by one author and one by another author. With the default limits, check for one running and one waiting from the first author and a deferral on the third. Verify even after webhook redelivery and Durable Object eviction that there is at most one managed run and the author still has only one waiting slot. Check the transition from deferred to waiting when the slot opens.
