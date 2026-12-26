import { createPrivateKey } from "node:crypto"
import { importPKCS8, SignJWT } from "jose"
import * as z from "zod"
import {
  approverUserIds,
  id,
  managementRef,
  managementRepo,
  mergeInstallation,
  oid,
  policyDigest,
  repoName,
  sameCandidate,
} from "./protocol.ts"
import type { Candidate, Env, Target } from "./protocol.ts"

export const workflow = "merge-policy.yml"
export const publishWorkflow = "publish-cache.yml"
const api = "https://api.github.com"
const check = "vug/merge-policy"
export const verifiedMergeTreeCheck = "vug/verified-merge-tree"
const pullSchema = z.object({
  number: id,
  user: z.object({ id }),
  state: z.enum(["open", "closed"]),
  draft: z.boolean(),
  merged: z.boolean(),
  merge_commit_sha: oid.nullable().optional(),
  base: z.object({ ref: z.string(), repo: z.object({ id }) }),
  head: z.object({ sha: oid, repo: z.object({ id }).nullable().optional() }),
})
const repositorySchema = z.object({ id, full_name: repoName, default_branch: z.string() })
const runSchema = z.object({
  id,
  head_sha: oid,
  status: z.string(),
  conclusion: z.string().nullable(),
  html_url: z.url(),
  display_title: z.string(),
})
export type Run = z.infer<typeof runSchema>
type Notice = {
  summary: string
  status: "queued" | "in_progress" | "completed"
  success?: boolean
  text?: string
}

export class GithubError extends Error {
  constructor(
    readonly status: number,
    method: string,
    path: string,
    readonly retryAfter?: number,
    readonly rateLimited = false,
  ) {
    super(`GitHub ${method} ${path} returned ${status}`)
  }
}

export class MergeMismatchError extends Error {
  constructor(
    readonly sha: string,
    detail: string,
  ) {
    super(`Merged commit ${sha} differs from the inspected candidate: ${detail}`)
  }
}

export class UnverifiedMergeError extends Error {
  constructor(detail: string) {
    super(`The merge result cannot be verified: ${detail}`)
  }
}

function lastPageFromLink(linkHeader: string | null) {
  if (!linkHeader) return undefined
  for (const part of linkHeader.split(",")) {
    if (!/;\s*rel="last"/i.test(part)) continue
    const urlMatch = part.match(/<([^>]+)>/)
    if (!urlMatch?.[1]) continue
    try {
      const page = new URL(urlMatch[1]).searchParams.get("page")
      if (page && /^[1-9][0-9]*$/.test(page)) return Number(page)
    } catch {
      return undefined
    }
  }
  return undefined
}

function hasNextPageLink(linkHeader: string | null) {
  if (!linkHeader) return false
  return linkHeader.split(",").some((part) => /;\s*rel="next"/i.test(part))
}

const REQUEST_TIMEOUT_MS = 10_000
const MAX_PERMISSION_LOOKUPS = 10
const MAX_REVIEW_PAGES = 10
const MAX_EVENT_PAGES = 10
const MAX_CHECK_PAGES = 5

export class GitHub {
  private readonly installations = new Map<string, { token: string; expires: number }>()

  constructor(private readonly env: Env) {}

  private async requestWithHeaders(
    path: string,
    token: string,
    method = "GET",
    input?: unknown,
  ): Promise<{ data: unknown; headers: Headers }> {
    // Unlike AbortSignal.timeout(), this timer does not outlive the request.
    const controller = new AbortController()
    const timer = setTimeout(
      () => controller.abort(new DOMException("The GitHub request timed out", "TimeoutError")),
      REQUEST_TIMEOUT_MS,
    )
    try {
      return await this.send(path, token, method, input, controller.signal)
    } finally {
      clearTimeout(timer)
    }
  }

  private async send(
    path: string,
    token: string,
    method: string,
    input: unknown,
    signal: AbortSignal,
  ): Promise<{ data: unknown; headers: Headers }> {
    const response = await fetch(api + path, {
      method,
      redirect: "manual",
      headers: {
        Accept: "application/vnd.github+json",
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
        "User-Agent": "vug-gate",
        "X-GitHub-Api-Version": "2026-03-10",
      },
      body: input === undefined ? undefined : JSON.stringify(input),
      signal,
    })
    if (!response.ok) {
      const retryHeader = response.headers.get("retry-after")
      const resetHeader = response.headers.get("x-ratelimit-reset")
      const remainingHeader = response.headers.get("x-ratelimit-remaining")
      let retryAfter: number | undefined
      if (retryHeader !== null && /^[0-9]+$/.test(retryHeader.trim())) {
        retryAfter = Math.max(1, Number(retryHeader.trim()))
      } else if (
        remainingHeader?.trim() === "0" &&
        resetHeader !== null &&
        /^[0-9]+$/.test(resetHeader.trim())
      ) {
        retryAfter = Math.max(1, Number(resetHeader.trim()) - Math.floor(Date.now() / 1000))
      }
      const rateLimited =
        response.status === 429 ||
        (response.status === 403 && (retryAfter !== undefined || remainingHeader?.trim() === "0"))
      await response.body?.cancel()
      throw new GithubError(response.status, method, path, retryAfter, rateLimited)
    }
    const data =
      response.status === 204 || response.status === 202 ? undefined : await response.json()
    return { data, headers: response.headers }
  }

  private async request(path: string, token: string, method = "GET", input?: unknown) {
    const { data } = await this.requestWithHeaders(path, token, method, input)
    return data
  }

  private async installation(target: Target, merge = false) {
    const app = merge ? this.env.MERGE_APP_ID : this.env.GITHUB_APP_ID
    const privateKey = merge ? this.env.MERGE_APP_PRIVATE_KEY : this.env.GITHUB_APP_PRIVATE_KEY
    if (!app || !privateKey) throw new Error("Missing GitHub App credentials")
    const key = `${app}:${target.installation_id}:${target.repo_id}`
    const cached = this.installations.get(key)
    if (cached && cached.expires > Date.now() + 60_000) return cached.token
    const pem = createPrivateKey(privateKey).export({
      type: "pkcs8",
      format: "pem",
    })
    const signingKey = await importPKCS8(pem, "RS256")
    const jwt = await new SignJWT({})
      .setProtectedHeader({ alg: "RS256" })
      .setIssuer(app)
      .setIssuedAt(Math.floor(Date.now() / 1000) - 30)
      .setExpirationTime("8m")
      .sign(signingKey)
    const value = z.object({ token: z.string().min(1), expires_at: z.iso.datetime() }).parse(
      await this.request(
        `/app/installations/${target.installation_id}/access_tokens`,
        jwt,
        "POST",
        {
          repository_ids: [target.repo_id],
          permissions: merge
            ? { contents: "write", pull_requests: "write", checks: "read" }
            : { contents: "read", pull_requests: "read", checks: "write" },
        },
      ),
    )
    this.installations.set(key, { token: value.token, expires: Date.parse(value.expires_at) })
    return value.token
  }

  async snapshot(target: Target, pr: number) {
    const token = await this.installation(target)
    const root = `/repos/${target.repo}`
    const [repository, pull] = await Promise.all([
      this.request(root, token).then((value) => repositorySchema.parse(value)),
      this.request(`${root}/pulls/${pr}`, token).then((value) => pullSchema.parse(value)),
    ])
    if (
      repository.id !== target.repo_id ||
      repository.full_name !== target.repo ||
      pull.base.repo.id !== repository.id ||
      pull.number !== pr
    ) {
      throw new Error("GitHub repository or pull request identity mismatch")
    }
    const { sha: head_sha } = pull.head
    const state = {
      author: pull.user.id,
      head: head_sha,
      branch: pull.base.ref,
      merged: pull.merged,
      mergeCommit: null as string | null,
      sameRepo: pull.head.repo ? pull.head.repo.id === repository.id : false,
    }
    const policy_digest = policyDigest(this.env)
    if (pull.state !== "open" || pull.draft || pull.base.ref !== repository.default_branch) {
      return { ...state, synced: false, empty: false, candidate: null }
    }
    const ref = repository.default_branch.split("/").map(encodeURIComponent).join("/")
    const [base, head, mergeCommit] = await Promise.all([
      this.request(`${root}/git/ref/heads/${ref}`, token).then((value) =>
        z.object({ object: z.object({ sha: oid }) }).parse(value),
      ),
      this.request(`${root}/git/commits/${head_sha}`, token).then((value) =>
        z.object({ sha: oid, tree: z.object({ sha: oid }) }).parse(value),
      ),
      this.testMergeCommit(token, root, pr),
    ])
    if (head.sha !== head_sha) throw new Error("GitHub commit identity mismatch")
    const comparison = z
      .object({ status: z.string() })
      .parse(
        await this.request(`${root}/compare/${base.object.sha}...${head_sha}?per_page=1`, token),
      )
    const candidate: Candidate = {
      repo: repository.full_name,
      repo_id: repository.id,
      pr,
      head_sha,
      base_sha: base.object.sha,
      tree_oid: head.tree.sha,
      policy_digest,
    }
    return {
      ...state,
      mergeCommit,
      synced: comparison.status === "ahead",
      // The base already contains every commit of the head.
      empty: comparison.status === "identical" || comparison.status === "behind",
      candidate,
    }
  }

  private async testMergeCommit(token: string, root: string, pr: number) {
    try {
      return z
        .object({ object: z.object({ sha: oid }) })
        .parse(await this.request(`${root}/git/ref/pull/${pr}/merge`, token)).object.sha
    } catch (error) {
      if (error instanceof GithubError && error.status === 404) return null
      throw error
    }
  }

  mergeTarget(target: Target) {
    const config = mergeInstallation(this.env)
    if (!config || config.repo_id !== target.repo_id) return null
    if (this.env.MERGE_APP_ID === this.env.GITHUB_APP_ID) {
      throw new Error("The inspection and merge Apps must have different identities")
    }
    return { ...target, installation_id: config.installation_id, branch: config.branch }
  }

  async approved(target: Target, candidate: Candidate, author: number) {
    const approvers = approverUserIds(this.env)
    const token = await this.installation(target, true)
    const root = `/repos/${target.repo}`
    const reviewSchema = z.array(
      z.object({
        id,
        state: z.string(),
        commit_id: oid.nullable(),
        user: z.object({ id, login: z.string() }).nullable(),
      }),
    )
    const latest = new Map<number, z.infer<typeof reviewSchema>[number]>()
    const recordReviews = (reviews: z.infer<typeof reviewSchema>) => {
      for (const review of reviews) {
        if (
          review.user &&
          review.user.id !== author &&
          ["APPROVED", "CHANGES_REQUESTED", "DISMISSED"].includes(review.state)
        ) {
          latest.set(review.user.id, review)
        }
      }
    }

    const firstPage = await this.requestWithHeaders(
      `${root}/pulls/${candidate.pr}/reviews?per_page=100&page=1`,
      token,
    )
    const firstReviews = reviewSchema.parse(firstPage.data)
    let reachedEnd = firstReviews.length < 100
    const lastPage = lastPageFromLink(firstPage.headers.get("link"))

    if (!reachedEnd && lastPage !== undefined && lastPage > MAX_REVIEW_PAGES) {
      const startPage = Math.max(2, lastPage - (MAX_REVIEW_PAGES - 1))
      for (let page = startPage; page <= lastPage; page++) {
        const current = await this.requestWithHeaders(
          `${root}/pulls/${candidate.pr}/reviews?per_page=100&page=${page}`,
          token,
        )
        const reviews = reviewSchema.parse(current.data)
        recordReviews(reviews)
        if (page === lastPage) {
          reachedEnd = !hasNextPageLink(current.headers.get("link"))
        }
      }
    } else {
      recordReviews(firstReviews)
      for (let page = 2; !reachedEnd && page <= MAX_REVIEW_PAGES; page++) {
        const reviews = reviewSchema.parse(
          await this.request(
            `${root}/pulls/${candidate.pr}/reviews?per_page=100&page=${page}`,
            token,
          ),
        )
        recordReviews(reviews)
        if (reviews.length < 100) reachedEnd = true
      }
    }
    if (!reachedEnd) return false

    const candidates = [...latest.values()]
      .filter(
        (
          review,
        ): review is z.infer<typeof reviewSchema>[number] & {
          user: { id: number; login: string }
        } =>
          review.state === "APPROVED" &&
          review.commit_id === candidate.head_sha &&
          review.user !== null,
      )
      .toSorted((left, right) => {
        const leftApprover = approvers.has(left.user.id) ? 0 : 1
        const rightApprover = approvers.has(right.user.id) ? 0 : 1
        return leftApprover - rightApprover || right.id - left.id
      })
      .slice(0, MAX_PERMISSION_LOOKUPS)

    const permissionSchema = z.object({
      permission: z.string(),
      role_name: z.string().optional(),
      user: z.object({ id }),
    })
    for (const review of candidates) {
      const result = permissionSchema.parse(
        await this.request(
          `${root}/collaborators/${encodeURIComponent(review.user.login)}/permission`,
          token,
        ),
      )
      const isAdmin = result.permission === "admin" || result.role_name === "admin"
      const isConfiguredApprover =
        approvers.has(review.user.id) &&
        (isAdmin ||
          result.role_name === "maintain" ||
          ["maintain", "write"].includes(result.permission))
      if (result.user.id === review.user.id && (isAdmin || isConfiguredApprover)) {
        return true
      }
    }
    return false
  }

  async updateBranch(target: Target, pr: number, expectedHeadSha: string) {
    const token = await this.installation(target, true)
    const root = `/repos/${target.repo}`
    try {
      await this.request(`${root}/pulls/${pr}/update-branch`, token, "PUT", {
        expected_head_sha: expectedHeadSha,
      })
      return true
    } catch (error) {
      if (
        error instanceof GithubError &&
        !error.rateLimited &&
        [403, 409, 422].includes(error.status)
      )
        return false
      throw error
    }
  }

  private async matchesMergeTree(
    token: string,
    root: string,
    candidate: Candidate,
    mergeCommitSha: string | null,
  ) {
    if (!mergeCommitSha || mergeCommitSha === candidate.head_sha) return false
    const commit = z
      .object({
        sha: oid,
        tree: z.object({ sha: oid }),
        parents: z.array(z.object({ sha: oid })),
      })
      .parse(await this.request(`${root}/git/commits/${mergeCommitSha}`, token))
    return (
      commit.sha === mergeCommitSha &&
      commit.parents.length === 2 &&
      commit.parents[0]?.sha === candidate.base_sha &&
      commit.parents[1]?.sha === candidate.head_sha &&
      commit.tree.sha === candidate.tree_oid
    )
  }

  async verifyMergeTree(target: Target, candidate: Candidate, mergeCommitSha: string | null) {
    if (!mergeCommitSha || mergeCommitSha === candidate.head_sha) return null
    const token = await this.installation(target)
    const root = `/repos/${target.repo}`
    if (!(await this.matchesMergeTree(token, root, candidate, mergeCommitSha))) return null
    return this.check(
      target,
      candidate.pr,
      candidate.head_sha,
      {
        status: "completed",
        success: true,
        summary: `Test merge commit ${mergeCommitSha} has parents ${candidate.base_sha} and ${candidate.head_sha} and tree ${candidate.tree_oid}.`,
      },
      undefined,
      verifiedMergeTreeCheck,
    )
  }

  async readyToMerge(
    inspection: Target,
    target: Target & { branch: string },
    candidate: Candidate,
    checkId: number,
    verifiedCheckId: number,
  ) {
    const root = `/repos/${target.repo}`
    const token = await this.installation(target, true)
    const checkRunSchema = z.object({
      id,
      app: z.object({ id }).nullable(),
      name: z.string(),
      external_id: z.string().nullable(),
      head_sha: oid,
      status: z.string(),
      conclusion: z.string().nullable(),
    })
    const run = checkRunSchema.parse(await this.request(`${root}/check-runs/${checkId}`, token))
    if (
      run.id !== checkId ||
      run.app?.id !== Number(this.env.GITHUB_APP_ID) ||
      run.name !== check ||
      run.external_id !== `${target.repo_id}:${candidate.pr}` ||
      run.head_sha !== candidate.head_sha ||
      run.status !== "completed" ||
      run.conclusion !== "success"
    )
      return false

    const comparison = z
      .object({ status: z.string() })
      .parse(
        await this.request(
          `${root}/compare/${candidate.base_sha}...${candidate.head_sha}?per_page=1`,
          token,
        ),
      )
    if (comparison.status !== "ahead") return false
    const latest = await this.snapshot(inspection, candidate.pr)
    if (
      latest.branch !== target.branch ||
      !latest.synced ||
      !latest.candidate ||
      !sameCandidate(candidate, latest.candidate) ||
      !latest.mergeCommit ||
      latest.mergeCommit === candidate.head_sha
    )
      return false
    const verifiedRun = checkRunSchema.parse(
      await this.request(`${root}/check-runs/${verifiedCheckId}`, token),
    )
    if (
      verifiedRun.id !== verifiedCheckId ||
      verifiedRun.app?.id !== Number(this.env.GITHUB_APP_ID) ||
      verifiedRun.name !== verifiedMergeTreeCheck ||
      verifiedRun.external_id !== `${target.repo_id}:${candidate.pr}` ||
      verifiedRun.head_sha !== candidate.head_sha ||
      verifiedRun.status !== "completed" ||
      verifiedRun.conclusion !== "success"
    )
      return false
    return this.matchesMergeTree(token, root, candidate, latest.mergeCommit)
  }

  async mergeCandidate(target: Target & { branch: string }, candidate: Candidate) {
    const token = await this.installation(target, true)
    return z.object({ merged: z.literal(true), sha: oid }).parse(
      await this.request(`/repos/${target.repo}/pulls/${candidate.pr}/merge`, token, "PUT", {
        sha: candidate.head_sha,
        merge_method: "squash",
      }),
    ).sha
  }

  async mergeState(target: Target & { branch: string }, pr: number) {
    const token = await this.installation(target, true)
    const root = `/repos/${target.repo}`
    const pull = pullSchema.parse(await this.request(`${root}/pulls/${pr}`, token))
    if (pull.number !== pr || pull.base.repo.id !== target.repo_id) {
      throw new UnverifiedMergeError(`pull request ${pr} identity mismatch`)
    }
    if (!pull.merged) return { merged: false, open: pull.state === "open" } as const
    if (pull.merge_commit_sha) return { merged: true, sha: pull.merge_commit_sha } as const
    const eventSchema = z.array(z.object({ event: z.string(), commit_id: oid.nullable() }))
    const first = await this.requestWithHeaders(
      `${root}/issues/${pr}/events?per_page=100&page=1`,
      token,
    )
    const firstEvents = eventSchema.parse(first.data)
    const lastPage = lastPageFromLink(first.headers.get("link"))
    if (lastPage !== undefined && lastPage > 1) {
      const minPage = Math.max(2, lastPage - (MAX_EVENT_PAGES - 2))
      for (let page = lastPage; page >= minPage; page--) {
        const events = eventSchema.parse(
          await this.request(`${root}/issues/${pr}/events?per_page=100&page=${page}`, token),
        )
        const merged = events.findLast((event) => event.event === "merged" && event.commit_id)
        if (merged?.commit_id) return { merged: true, sha: merged.commit_id } as const
      }
      const firstMerged = firstEvents.findLast(
        (event) => event.event === "merged" && event.commit_id,
      )
      if (firstMerged?.commit_id) return { merged: true, sha: firstMerged.commit_id } as const
    } else {
      const firstMerged = firstEvents.findLast(
        (event) => event.event === "merged" && event.commit_id,
      )
      if (firstMerged?.commit_id) return { merged: true, sha: firstMerged.commit_id } as const
      if (firstEvents.length === 100) {
        for (let page = 2; page <= MAX_EVENT_PAGES; page++) {
          const events = eventSchema.parse(
            await this.request(`${root}/issues/${pr}/events?per_page=100&page=${page}`, token),
          )
          const merged = events.findLast((event) => event.event === "merged" && event.commit_id)
          if (merged?.commit_id) return { merged: true, sha: merged.commit_id } as const
          if (events.length < 100) break
        }
      }
    }
    throw new UnverifiedMergeError(`pull request ${pr} is merged but its merge commit is unknown`)
  }

  async verifyMergedCommit(target: Target & { branch: string }, candidate: Candidate, sha: string) {
    const token = await this.installation(target, true)
    const commit = z
      .object({
        tree: z.object({ sha: oid }),
        parents: z.array(z.object({ sha: oid })),
      })
      .parse(await this.request(`/repos/${target.repo}/git/commits/${sha}`, token))
    if (
      commit.tree.sha !== candidate.tree_oid ||
      commit.parents.length !== 1 ||
      commit.parents[0]?.sha !== candidate.base_sha
    ) {
      throw new MergeMismatchError(
        sha,
        `expected tree ${candidate.tree_oid} and parent ${candidate.base_sha}, got tree ${commit.tree.sha} and parents ${commit.parents.map((parent) => parent.sha).join(",")}`,
      )
    }
  }

  async managedRun(path: string, method = "GET", input?: unknown) {
    const repo = managementRepo(this.env)
    return this.request(
      `/repos/${repo}/actions/${path}`,
      this.env.GITHUB_ACTIONS_TOKEN,
      method,
      input,
    )
  }

  async dispatchPublish(target: Target & { branch?: string }, candidate: Candidate, sha: string) {
    await this.managedRun(`workflows/${publishWorkflow}/dispatches`, "POST", {
      ref: managementRef(this.env),
      inputs: {
        publish: JSON.stringify({
          repo: target.repo,
          ...(target.branch ? { branch: target.branch } : {}),
          base_sha: candidate.base_sha,
          sha,
          pr: candidate.pr,
        }),
      },
    })
  }

  async readRun(run: number) {
    return runSchema.parse(await this.managedRun(`runs/${run}`))
  }

  async check(
    target: Target,
    pr: number,
    head: string,
    notice: Notice,
    knownId?: number,
    checkName = check,
  ) {
    const token = await this.installation(target)
    const root = `/repos/${target.repo}`
    const external_id = `${target.repo_id}:${pr}`
    const body = {
      name: checkName,
      external_id,
      status: notice.status,
      ...(notice.status === "completed"
        ? { conclusion: notice.success ? "success" : "failure" }
        : {}),
      output: {
        title: checkName,
        summary: notice.summary,
        ...(notice.text ? { text: notice.text } : {}),
      },
    }
    if (knownId !== undefined && notice.status === "completed") {
      try {
        return z
          .object({ id })
          .parse(await this.request(`${root}/check-runs/${knownId}`, token, "PATCH", body)).id
      } catch (error) {
        if (!(error instanceof GithubError) || error.status !== 404) throw error
        knownId = undefined
      }
    }
    const runsSchema = z.object({
      check_runs: z.array(z.object({ id, external_id: z.string().nullable(), status: z.string() })),
    })
    let matchedId: number | undefined
    for (let page = 1; page <= MAX_CHECK_PAGES; page++) {
      const runs = runsSchema.parse(
        await this.request(
          `${root}/commits/${head}/check-runs?check_name=${encodeURIComponent(checkName)}&app_id=${encodeURIComponent(this.env.GITHUB_APP_ID)}&filter=all&per_page=100&page=${page}`,
          token,
        ),
      )
      for (const run of runs.check_runs) {
        if (
          run.external_id === external_id &&
          (notice.status === "completed" || run.status !== "completed")
        ) {
          matchedId = Math.max(matchedId ?? 0, run.id)
        }
      }
      if (runs.check_runs.length < 100) break
    }
    knownId = matchedId
    if (knownId === undefined) {
      return z
        .object({ id })
        .parse(await this.request(`${root}/check-runs`, token, "POST", { ...body, head_sha: head }))
        .id
    }
    return z
      .object({ id })
      .parse(await this.request(`${root}/check-runs/${knownId}`, token, "PATCH", body)).id
  }
}
