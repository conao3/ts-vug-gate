import { env } from "cloudflare:workers"
import {
  evictDurableObject,
  runDurableObjectAlarm,
  runInDurableObject,
  SELF,
} from "cloudflare:test"
import { setupNetwork } from "@msw/cloudflare"
import { exportJWK, generateKeyPair, SignJWT } from "jose"
import { http, HttpResponse } from "msw"
import { afterAll, afterEach, beforeAll, expect, it } from "vitest"
import { Buffer } from "node:buffer"
import * as z from "zod"
import { dispatchSchema, parseEnv } from "../src/protocol.ts"
import type { Decision, Dispatch, Env } from "../src/protocol.ts"

const network = setupNetwork()
declare global {
  namespace Cloudflare {
    interface Env extends WorkerEnv {}
  }
}
type WorkerEnv = Env
const config = env
const worker = SELF
const sha = (digit: string) => digit.repeat(40)
const mergedShaOf = (pr: number) => `${pr.toString(16).padStart(4, "0")}${"9".repeat(36)}`
const origin = "https://api.github.com"
const repo = `${origin}/repos/example/packages`
const actions = `${origin}/repos/example/gate/actions`
const snapshots = new Map([
  [1, { author: 100, head: sha("1") }],
  [2, { author: 100, head: sha("2") }],
  [3, { author: 100, head: sha("3") }],
  [4, { author: 101, head: sha("4") }],
])
const closed = new Set<number>()
const checks: {
  id: number
  name: string
  head_sha?: string
  external_id: string
  status: string
  conclusion?: string
  output: { summary: string }
}[] = []
const jobs: {
  candidate: Dispatch
  status: string
  conclusion: string | null
  headSha?: string
}[] = []
const checkBody = z.object({
  name: z.string(),
  head_sha: z.string().optional(),
  external_id: z.string(),
  status: z.string(),
  conclusion: z.string().optional(),
  output: z.object({ summary: z.string(), text: z.string().optional() }),
})
let reads = 0
const signing = await generateKeyPair("RS256", { extractable: true })
const jwk = { ...(await exportJWK(signing.publicKey)), kid: "test-jwk", alg: "RS256" }

beforeAll(() => {
  network.enable()
  network.use(
    http.get("https://token.actions.githubusercontent.com/.well-known/jwks", () =>
      HttpResponse.json({ keys: [jwk] }),
    ),
    http.post(`${origin}/app/installations/10/access_tokens`, () =>
      HttpResponse.json(
        { token: "installation", expires_at: new Date(Date.now() + 3_600_000).toISOString() },
        { status: 201 },
      ),
    ),
    http.get(repo, () =>
      HttpResponse.json({ id: 99, full_name: "example/packages", default_branch: "master" }),
    ),
    http.get(`${repo}/pulls/:pr`, ({ params }) => {
      reads++
      const row = snapshots.get(Number(params.pr))
      if (!row) return new HttpResponse(null, { status: 404 })
      return HttpResponse.json({
        number: Number(params.pr),
        state: closed.has(Number(params.pr)) ? "closed" : "open",
        draft: false,
        merged: false,
        user: { id: row.author },
        base: { ref: "master", repo: { id: 99 } },
        head: { sha: row.head },
      })
    }),
    http.get(`${repo}/git/ref/heads/master`, () =>
      HttpResponse.json({ object: { sha: sha("a") } }),
    ),
    http.get(`${repo}/git/ref/pull/:pr/merge`, () => new HttpResponse(null, { status: 404 })),
    http.get(`${repo}/git/commits/:head`, ({ params }) =>
      HttpResponse.json({ sha: params.head, tree: { sha: sha("b") } }),
    ),
    http.get(`${repo}/compare/:range`, () => HttpResponse.json({ status: "ahead" })),
    http.get(`${repo}/commits/:head/check-runs`, ({ params, request }) => {
      const checkName = new URL(request.url).searchParams.get("check_name")
      const latest = new Map(checks.map((entry) => [entry.id, entry]))
      return HttpResponse.json({
        check_runs: [...latest.values()].filter(
          (entry) => entry.head_sha === params.head && (!checkName || entry.name === checkName),
        ),
      })
    }),
    http.post(`${repo}/check-runs`, async ({ request }) => {
      const body = checkBody.parse(await request.json())
      const id = checks.length + 50
      checks.push({ ...body, id })
      return HttpResponse.json({ id }, { status: 201 })
    }),
    http.patch(`${repo}/check-runs/:id`, async ({ request, params }) => {
      const id = Number(params.id)
      const before = checks.findLast((entry) => entry.id === id)
      const body = checkBody.parse(await request.json())
      checks.push({ ...before, ...body, head_sha: body.head_sha ?? before?.head_sha, id })
      return HttpResponse.json({ id })
    }),
    http.post(`${actions}/workflows/merge-policy.yml/dispatches`, async ({ request }) => {
      const data = z
        .object({ inputs: z.object({ candidate: z.string() }) })
        .parse(await request.json())
      jobs.push({
        candidate: dispatchSchema.parse(JSON.parse(data.inputs.candidate)),
        status: "in_progress",
        conclusion: null,
      })
      return HttpResponse.json({ workflow_run_id: jobs.length })
    }),
    http.post(`${actions}/runs/:id/cancel`, ({ params }) => {
      const job = jobs[Number(params.id) - 1]
      if (!job) return new HttpResponse(null, { status: 404 })
      job.status = "completed"
      job.conclusion = "cancelled"
      return new HttpResponse(null, { status: 202 })
    }),
    http.get(`${actions}/workflows/merge-policy.yml/runs`, () => {
      return HttpResponse.json({
        workflow_runs: jobs
          .map((job, index) => ({ job, id: index + 1 }))
          .map(({ job, id }) => ({ id, display_title: `Merge policy ${job.candidate.id}` })),
      })
    }),
    http.get(`${actions}/runs/:id`, ({ params }) => {
      const id = Number(params.id)
      const job = jobs[id - 1]
      if (!job) return new HttpResponse(null, { status: 404 })
      return HttpResponse.json({
        id,
        display_title: `Merge policy ${job.candidate.id}`,
        status: job.status,
        conclusion: job.conclusion,
        head_sha: job.headSha ?? config.MANAGEMENT_SHA,
        html_url: "https://example.test/run",
      })
    }),
  )
})

afterAll(() => network.disable())

const stub = () => config.QUEUE.getByName("merge-policy")

// Queues share `jobs`, so a queue must not dispatch from a late alarm once its test moved on.
const opened: ReturnType<typeof stub>[] = []
async function closeQueues() {
  for (const queue of opened.splice(0)) {
    await runInDurableObject(queue, async (_instance, state) => {
      state.storage.sql.exec("DELETE FROM queue")
      await state.storage.deleteAlarm()
    })
  }
}
async function openQueue(name: string) {
  await closeQueues()
  const queue = config.QUEUE.getByName(name)
  opened.push(queue)
  return queue
}
afterEach(closeQueues)

async function event(
  number?: number,
  valid = true,
  repoId = 99,
  kind: "pull_request" | "push" = "pull_request",
) {
  const body = JSON.stringify(
    kind === "push"
      ? { repository: { id: repoId } }
      : {
          number,
          repository: { id: repoId },
          action: "closed",
          pull_request: { draft: true, head: { sha: sha("f") }, user: { id: 999 } },
        },
  )
  const encoder = new TextEncoder()
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(valid ? config.GITHUB_WEBHOOK_SECRET : "incorrect"),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  )
  const signature = Buffer.from(
    await crypto.subtle.sign("HMAC", key, encoder.encode(body)),
  ).toString("hex")
  return worker.fetch("https://example.test/webhook", {
    method: "POST",
    body,
    headers: { "x-hub-signature-256": `sha256=${signature}`, "x-github-event": kind },
  })
}

async function result(
  candidate: Dispatch,
  run: number,
  workflowSha = config.MANAGEMENT_SHA,
  decision: Decision = "auto_merge",
  review?: string,
) {
  const token = await new SignJWT({
    repository: config.MANAGEMENT_REPO,
    repository_id: config.MANAGEMENT_REPOSITORY_ID,
    sha: workflowSha,
    workflow_sha: workflowSha,
    workflow_ref: "example/gate/.github/workflows/merge-policy.yml@refs/heads/master",
    event_name: "workflow_dispatch",
    run_id: String(run),
    run_attempt: "1",
    runner_environment: "github-hosted",
  })
    .setProtectedHeader({ alg: "RS256", kid: "test-jwk" })
    .setIssuer("https://token.actions.githubusercontent.com")
    .setAudience("vug-gate-result")
    .setIssuedAt()
    .setExpirationTime("5m")
    .sign(signing.privateKey)
  return worker.fetch("https://example.test/result", {
    method: "POST",
    body: JSON.stringify({ candidate, decision, ...(review ? { review } : {}) }),
    headers: { authorization: `Bearer ${token}` },
  })
}

async function completeLatestJob(decision: Decision, review?: string) {
  const runNumber = jobs.length
  const job = jobs[runNumber - 1]
  if (!job) throw new Error("Missing dispatched job")
  expect(
    (await result(job.candidate, runNumber, config.MANAGEMENT_SHA, decision, review)).status,
  ).toBe(204)
  job.status = "completed"
  job.conclusion = "success"
  return job
}

const stored = z.object({
  pr: z.number(),
  phase: z.string(),
  approvalPoll: z.number().optional(),
  active: z.object({ job: dispatchSchema }).optional(),
})
async function entries(queue = stub()) {
  return runInDurableObject(queue, (_instance, state) =>
    state.storage.sql
      .exec<{ entry: string }>("SELECT entry FROM queue ORDER BY pr")
      .toArray()
      .map((row) => stored.parse(JSON.parse(row.entry))),
  )
}

async function alarms(count: number, queue = stub()) {
  for (let index = 0; index < count; index++) {
    if (!(await runDurableObjectAlarm(queue))) break
  }
}

async function intake(queue: ReturnType<typeof stub>, pr: number) {
  expect(
    (
      await queue.fetch("https://example.test/intake", {
        method: "POST",
        body: JSON.stringify({ repo: 99, pr }),
      })
    ).status,
  ).toBe(202)
}

async function setAmbiguousDispatch(queue: ReturnType<typeof stub>, pr: number, age: number) {
  await runInDurableObject(queue, (_instance, state) => {
    state.storage.sql.exec(
      "UPDATE queue SET entry = json_set(json_remove(entry, '$.active.run'), '$.active.poll', 0, '$.active.attempted', ?) WHERE pr = ?",
      Date.now() - age,
      pr,
    )
  })
}

it("authenticates intake and results and preserves slots across replay, cancellation and a restart", async () => {
  expect((await event(1, false)).status).toBe(401)
  expect(reads).toBe(0)
  for (const pr of [1, 1, 2, 3, 4]) expect((await event(pr)).status).toBe(202)
  await alarms(14)
  expect(jobs.map((job) => job.candidate.pr)).toEqual([1])
  const old = jobs[0]
  if (!old) throw new Error("Missing first dispatch")
  expect(old.candidate).toMatchObject({
    head_sha: sha("1"),
    base_sha: sha("a"),
    tree_oid: sha("b"),
  })
  expect((await entries()).map(({ phase }) => phase)).toEqual([
    "running",
    "waiting",
    "deferred",
    "waiting",
  ])
  expect(
    checks.some(
      (check) => check.conclusion === "failure" && check.output.summary.startsWith("Deferred"),
    ),
  ).toBe(true)

  await evictDurableObject(stub())
  expect((await event(1)).status).toBe(202)
  await alarms(3)
  expect(jobs).toHaveLength(1)
  expect((await entries()).map(({ phase }) => phase)).toEqual([
    "running",
    "waiting",
    "deferred",
    "waiting",
  ])
  expect((await result(old.candidate, 1, sha("5"))).status).toBe(401)
  expect((await result({ ...old.candidate, tree_oid: sha("6") }, 1)).status).toBe(409)

  snapshots.set(1, { author: 100, head: sha("5") })
  expect((await event(1)).status).toBe(202)
  expect((await result(old.candidate, 1)).status).toBe(409)
  await alarms(3)
  expect(checks.findLast((check) => check.head_sha === sha("1"))).toMatchObject({
    status: "completed",
    conclusion: "failure",
    output: { summary: "A newer candidate replaced this result." },
  })
  expect(old.conclusion).toBe("cancelled")
  expect(jobs).toHaveLength(1)
  await runInDurableObject(stub(), (_instance, state) => {
    state.storage.sql.exec(
      "UPDATE queue SET entry = json_set(entry, '$.active.poll', 0) WHERE pr = 1",
    )
  })
  await alarms(5)
  const current = jobs[1]
  if (!current) throw new Error("Missing replacement dispatch")
  expect(current.candidate).toMatchObject({ pr: 1, head_sha: sha("5") })
  expect(current.candidate.id).not.toBe(old.candidate.id)
  expect((await result(current.candidate, 2)).status).toBe(204)
  expect((await result(current.candidate, 2)).status).toBe(204)
  current.status = "completed"
  current.conclusion = "success"
  await alarms(3)
  expect(
    checks.filter((check) => check.conclusion === "success").map((check) => check.head_sha),
  ).toEqual([sha("5")])
  expect((await result(current.candidate, 2)).status).toBe(409)

  const completed = checks.findLast((check) => check.head_sha === sha("5"))
  for (const pr of [1, 2, 3]) {
    closed.add(pr)
    expect((await event(pr)).status).toBe(202)
  }
  await alarms(4)
  closed.delete(1)
  expect((await event(1)).status).toBe(202)
  await alarms(2)
  const reopened = checks.findLast((check) => check.head_sha === sha("5"))
  expect(reopened?.id).not.toBe(completed?.id)
  expect(reopened?.status).toBe("queued")
}, 30_000)

it("requeues a synchronized replacement when its predecessor's ambiguous dispatch expires", async () => {
  const queue = await openQueue("replacement-expiry")
  const pr = 30
  snapshots.set(pr, { author: 110, head: sha("1") })
  await intake(queue, pr)
  await alarms(6, queue)
  const old = jobs.pop()?.candidate
  expect(old).toMatchObject({ pr, head_sha: sha("1") })
  await setAmbiguousDispatch(queue, pr, 60_000)

  snapshots.set(pr, { author: 110, head: sha("2") })
  await intake(queue, pr)
  await alarms(4, queue)
  expect((await entries(queue))[0]).toMatchObject({ phase: "running", active: { job: old } })
  await setAmbiguousDispatch(queue, pr, 16 * 60_000)
  await alarms(1, queue)
  const [queued] = await entries(queue)
  expect(queued?.phase).toBe("waiting")
  expect(queued?.active).toBeUndefined()

  await alarms(6, queue)
  const replacement = jobs.at(-1)?.candidate
  expect(replacement).toMatchObject({ pr, head_sha: sha("2") })
  expect(replacement?.id).not.toBe(old?.id)
})

it("defers an expired replacement when the author already occupies the waiting slot", async () => {
  const queue = await openQueue("replacement-expiry-deferred")
  const pr = 33
  const waiting = 34
  snapshots.set(pr, { author: 113, head: sha("5") })
  snapshots.set(waiting, { author: 113, head: sha("6") })
  await intake(queue, pr)
  await alarms(6, queue)
  const old = jobs.pop()?.candidate
  expect(old).toMatchObject({ pr, head_sha: sha("5") })
  await setAmbiguousDispatch(queue, pr, 60_000)

  await intake(queue, waiting)
  await alarms(3, queue)
  expect((await entries(queue)).map(({ pr: id, phase }) => [id, phase])).toEqual([
    [pr, "running"],
    [waiting, "waiting"],
  ])

  snapshots.set(pr, { author: 113, head: sha("7") })
  await intake(queue, pr)
  await alarms(3, queue)
  await setAmbiguousDispatch(queue, pr, 16 * 60_000)
  await alarms(1, queue)
  const afterExpiry = await entries(queue)
  expect(afterExpiry.filter((row) => row.phase === "waiting")).toHaveLength(1)
  const deferred = afterExpiry.find((row) => row.pr === pr)
  expect(deferred?.phase).toBe("deferred")
  expect(deferred?.active).toBeUndefined()
})

it("releases the global slot when run listing keeps failing past dispatch expiry", async () => {
  const queue = await openQueue("run-list-expiry")
  const pr = 31
  const waiting = 32
  snapshots.set(pr, { author: 111, head: sha("3") })
  snapshots.set(waiting, { author: 112, head: sha("4") })
  await intake(queue, pr)
  await alarms(6, queue)
  const old = jobs.pop()?.candidate
  expect(old).toMatchObject({ pr })
  await intake(queue, waiting)
  await alarms(3, queue)
  expect((await entries(queue)).map(({ phase }) => phase)).toEqual(["running", "waiting"])

  let fail = true
  let failures = 0
  network.use(
    http.get(`${actions}/workflows/merge-policy.yml/runs`, () => {
      if (!fail) return undefined
      failures++
      return new HttpResponse(null, { status: 503 })
    }),
  )
  try {
    await setAmbiguousDispatch(queue, pr, 60_000)
    await expect(runDurableObjectAlarm(queue)).rejects.toThrow("returned 503")
    expect((await entries(queue))[0]).toMatchObject({ phase: "running", active: { job: old } })

    await setAmbiguousDispatch(queue, pr, 16 * 60_000)
    await alarms(1, queue)
    expect(failures).toBe(2)
    const [queued] = await entries(queue)
    expect(queued?.phase).toBe("waiting")
    expect(queued?.active).toBeUndefined()
    await alarms(6, queue)
    expect(jobs.at(-1)?.candidate.pr).toBe(waiting)
  } finally {
    fail = false
  }
})

it("only squashes a matching candidate with the inspection App's successful check", async () => {
  const { GitHub, MergeMismatchError } = await import("../src/github.ts")
  const github = new GitHub({
    ...config,
    GITHUB_APP_ID: "11",
    MERGE_APP_ID: "22",
    MERGE_APP_PRIVATE_KEY: config.GITHUB_APP_PRIVATE_KEY,
    MERGE_INSTALLATION: JSON.stringify({ repo_id: 99, installation_id: 20, branch: "master" }),
  })
  const inspection = { repo: "example/packages", repo_id: 99, installation_id: 10 }
  const merger = github.mergeTarget(inspection)!
  const testMergeSha = sha("e")
  snapshots.set(9, { author: 100, head: sha("9") })
  let appId = 22
  let verifiedHeadSha = sha("9")
  let mergedTreeSha = sha("b")
  let mergedParentSha = sha("a")
  let merges = 0
  network.use(
    http.post(`${origin}/app/installations/20/access_tokens`, () =>
      HttpResponse.json({
        token: "merge-installation",
        expires_at: new Date(Date.now() + 3_600_000).toISOString(),
      }),
    ),
    http.get(`${repo}/pulls/9`, () => {
      const row = snapshots.get(9)!
      return HttpResponse.json({
        number: 9,
        state: "open",
        draft: false,
        merged: false,
        user: { id: row.author },
        base: { ref: "master", repo: { id: 99 } },
        head: { sha: row.head, repo: { id: 99 } },
      })
    }),
    http.get(`${repo}/git/ref/pull/9/merge`, () =>
      HttpResponse.json({ object: { sha: testMergeSha } }),
    ),
    http.get(`${repo}/git/commits/${testMergeSha}`, () =>
      HttpResponse.json({
        sha: testMergeSha,
        tree: { sha: sha("b") },
        parents: [{ sha: sha("a") }, { sha: sha("9") }],
      }),
    ),
    http.get(`${repo}/check-runs/123`, () =>
      HttpResponse.json({
        id: 123,
        app: { id: appId },
        name: "vug/merge-policy",
        external_id: "99:9",
        head_sha: sha("9"),
        status: "completed",
        conclusion: "success",
      }),
    ),
    http.get(`${repo}/check-runs/124`, () =>
      HttpResponse.json({
        id: 124,
        app: { id: appId },
        name: "vug/verified-merge-tree",
        external_id: "99:9",
        head_sha: verifiedHeadSha,
        status: "completed",
        conclusion: "success",
      }),
    ),
    http.get(`${repo}/compare/:range`, () => HttpResponse.json({ status: "ahead" })),
    http.put(`${repo}/pulls/9/merge`, async ({ request }) => {
      expect(request.headers.get("authorization")).toBe("Bearer merge-installation")
      expect(await request.json()).toEqual({ sha: sha("9"), merge_method: "squash" })
      merges++
      return HttpResponse.json({ merged: true, sha: sha("c") })
    }),
    http.get(`${repo}/git/commits/${sha("c")}`, () =>
      HttpResponse.json({ tree: { sha: mergedTreeSha }, parents: [{ sha: mergedParentSha }] }),
    ),
  )

  const { candidate } = await github.snapshot(inspection, 9)
  if (!candidate) throw new Error("Missing fixture candidate")

  const attemptSquash = async (targetArg: typeof merger, candidateArg: typeof candidate) => {
    if (!(await github.readyToMerge(inspection, targetArg, candidateArg, 123, 124))) return false
    const mergedSha = await github.mergeCandidate(targetArg, candidateArg)
    await github.verifyMergedCommit(targetArg, candidateArg, mergedSha)
    return true
  }

  expect(await attemptSquash(merger, candidate)).toBe(false)
  appId = 11
  expect(await attemptSquash(merger, { ...candidate, base_sha: sha("d") })).toBe(false)
  expect(await attemptSquash(merger, { ...candidate, tree_oid: sha("d") })).toBe(false)
  verifiedHeadSha = testMergeSha
  expect(await attemptSquash(merger, candidate)).toBe(false)
  verifiedHeadSha = sha("9")
  snapshots.set(9, { author: 100, head: sha("8") })
  expect(await attemptSquash(merger, candidate)).toBe(false)
  expect(merges).toBe(0)
  snapshots.set(9, { author: 100, head: sha("9") })
  expect(await attemptSquash(merger, candidate)).toBe(true)
  expect(merges).toBe(1)
  expect(await attemptSquash({ ...merger, branch: "other" }, candidate)).toBe(false)
  expect(merges).toBe(1)

  mergedTreeSha = sha("d")
  await expect(attemptSquash(merger, candidate)).rejects.toThrow(MergeMismatchError)
  mergedTreeSha = sha("b")
  mergedParentSha = sha("d")
  await expect(attemptSquash(merger, candidate)).rejects.toThrow(MergeMismatchError)

  const review = {
    id: 1,
    state: "APPROVED",
    commit_id: sha("8"),
    user: { id: 101, login: "maintainer" },
  }
  const reviews = [review]
  let permission = "admin"
  let roleName: string | undefined
  network.use(
    http.get(`${repo}/pulls/9/reviews`, () => HttpResponse.json(reviews)),
    http.get(`${repo}/collaborators/maintainer/permission`, () =>
      HttpResponse.json({
        permission,
        ...(roleName ? { role_name: roleName } : {}),
        user: { id: 101 },
      }),
    ),
  )
  expect(await github.approved(merger, candidate, 100)).toBe(false)
  review.commit_id = sha("9")
  expect(await github.approved(merger, candidate, 101)).toBe(false)
  permission = "write"
  expect(await github.approved(merger, candidate, 100)).toBe(false)
  permission = "admin"
  expect(await github.approved(merger, candidate, 100)).toBe(true)

  const withApprovers = (ids: string | undefined) =>
    new GitHub({
      ...config,
      GITHUB_APP_ID: "11",
      MERGE_APP_ID: "22",
      MERGE_APP_PRIVATE_KEY: config.GITHUB_APP_PRIVATE_KEY,
      MERGE_INSTALLATION: JSON.stringify({ repo_id: 99, installation_id: 20, branch: "master" }),
      APPROVER_USER_IDS: ids,
    })
  const approverGithub = withApprovers("[101]")
  permission = "write"
  expect(await approverGithub.approved(merger, candidate, 100)).toBe(true)
  expect(await withApprovers("[102]").approved(merger, candidate, 100)).toBe(false)
  expect(await withApprovers(undefined).approved(merger, candidate, 100)).toBe(false)
  permission = "read"
  roleName = "maintain"
  expect(await approverGithub.approved(merger, candidate, 100)).toBe(true)
  roleName = undefined
  for (const denied of ["read", "none"]) {
    permission = denied
    expect(await approverGithub.approved(merger, candidate, 100)).toBe(false)
  }
  permission = "write"
  expect(await approverGithub.approved(merger, candidate, 101)).toBe(false)
  review.commit_id = sha("8")
  expect(await approverGithub.approved(merger, candidate, 100)).toBe(false)
  review.commit_id = sha("9")
  await expect(withApprovers("[101").approved(merger, candidate, 100)).rejects.toThrow(
    "APPROVER_USER_IDS must be a JSON array",
  )
  await expect(withApprovers('["not-a-number"]').approved(merger, candidate, 100)).rejects.toThrow()

  reviews.push({ ...review, id: 2, state: "DISMISSED" })
  permission = "admin"
  expect(await github.approved(merger, candidate, 100)).toBe(false)
  expect(await approverGithub.approved(merger, candidate, 100)).toBe(false)

  // Bound permission lookups to <= 10 even with 30 approvals, prioritizing APPROVER_USER_IDS
  let permissionCalls = 0
  network.use(
    http.get(`${repo}/pulls/9/reviews`, ({ request }) => {
      const page = Number(new URL(request.url).searchParams.get("page") ?? "1")
      if (page > 1) return HttpResponse.json([])
      return HttpResponse.json(
        Array.from({ length: 30 }, (_, index) => ({
          id: index + 10,
          state: "APPROVED",
          commit_id: sha("9"),
          user: { id: 1000 + index, login: `reviewer-${index}` },
        })),
      )
    }),
    http.get(`${repo}/collaborators/:login/permission`, ({ params }) => {
      permissionCalls++
      const index = Number(String(params.login).replace("reviewer-", ""))
      return HttpResponse.json({
        permission: index === 29 ? "write" : "read",
        role_name: index === 29 ? "maintain" : "read",
        user: { id: 1000 + index },
      })
    }),
  )
  expect(await withApprovers("[1029]").approved(merger, candidate, 100)).toBe(true)
  expect(permissionCalls).toBe(1)

  permissionCalls = 0
  expect(await github.approved(merger, candidate, 100)).toBe(false)
  expect(permissionCalls).toBe(10)

  // 500 COMMENTED reviews followed by a 501st APPROVED review on page 6 (and Link rel="last" jump for >10 pages)
  network.use(
    http.get(`${repo}/pulls/9/reviews`, ({ request }) => {
      const page = Number(new URL(request.url).searchParams.get("page") ?? "1")
      if (page <= 11) {
        return HttpResponse.json(
          Array.from({ length: 100 }, (_, index) => ({
            id: (page - 1) * 100 + index + 1,
            state: "COMMENTED",
            commit_id: sha("9"),
            user: { id: 2000 + index, login: `commenter-${index}` },
          })),
          {
            headers:
              page === 1
                ? {
                    link: `<${repo}/pulls/9/reviews?per_page=100&page=2>; rel="next", <${repo}/pulls/9/reviews?per_page=100&page=12>; rel="last"`,
                  }
                : undefined,
          },
        )
      }
      return HttpResponse.json([
        {
          id: 1201,
          state: "APPROVED",
          commit_id: sha("9"),
          user: { id: 101, login: "maintainer" },
        },
      ])
    }),
    http.get(`${repo}/collaborators/maintainer/permission`, () =>
      HttpResponse.json({ permission: "admin", user: { id: 101 } }),
    ),
  )
  expect(await github.approved(merger, candidate, 100)).toBe(true)

  // Fail closed when >10 review pages exist and an early page-1 approval is superseded on a skipped page
  for (const overridingState of ["CHANGES_REQUESTED", "DISMISSED"] as const) {
    network.use(
      http.get(`${repo}/pulls/9/reviews`, ({ request }) => {
        const page = Number(new URL(request.url).searchParams.get("page") ?? "1")
        if (page === 1) {
          return HttpResponse.json(
            [
              {
                id: 1,
                state: "APPROVED",
                commit_id: sha("9"),
                user: { id: 101, login: "maintainer" },
              },
              ...Array.from({ length: 99 }, (_, index) => ({
                id: index + 2,
                state: "COMMENTED",
                commit_id: sha("9"),
                user: { id: 3000 + index, login: `commenter-p1-${index}` },
              })),
            ],
            {
              headers: {
                link: `<${repo}/pulls/9/reviews?per_page=100&page=2>; rel="next", <${repo}/pulls/9/reviews?per_page=100&page=12>; rel="last"`,
              },
            },
          )
        }
        if (page === 2) {
          return HttpResponse.json([
            {
              id: 101,
              state: overridingState,
              commit_id: sha("9"),
              user: { id: 101, login: "maintainer" },
            },
            ...Array.from({ length: 99 }, (_, index) => ({
              id: 102 + index,
              state: "COMMENTED",
              commit_id: sha("9"),
              user: { id: 3100 + index, login: `commenter-p2-${index}` },
            })),
          ])
        }
        if (page <= 11) {
          return HttpResponse.json(
            Array.from({ length: 100 }, (_, index) => ({
              id: (page - 1) * 100 + index + 1,
              state: "COMMENTED",
              commit_id: sha("9"),
              user: { id: 3200 + index, login: `commenter-${page}-${index}` },
            })),
          )
        }
        return HttpResponse.json([
          {
            id: 1201,
            state: "COMMENTED",
            commit_id: sha("9"),
            user: { id: 3999, login: "commenter-final" },
          },
        ])
      }),
    )
    expect(await github.approved(merger, candidate, 100)).toBe(false)
  }

  // check() updates knownId directly via PATCH without listing check-runs, and paginates when knownId is absent
  let listCalls = 0
  let patchCalls = 0
  let interceptCheck777 = true
  try {
    network.use(
      http.get(`${repo}/commits/${sha("9")}/check-runs`, ({ request }) => {
        if (!interceptCheck777) return undefined
        listCalls++
        const page = Number(new URL(request.url).searchParams.get("page") ?? "1")
        if (page === 1) {
          return HttpResponse.json({
            check_runs: Array.from({ length: 100 }, (_, index) => ({
              id: index + 1,
              external_id: "99:999",
              status: "completed",
            })),
          })
        }
        return HttpResponse.json({
          check_runs: [{ id: 777, external_id: "99:9", status: "in_progress" }],
        })
      }),
      http.patch(`${repo}/check-runs/777`, async ({ request }) => {
        if (!interceptCheck777) return undefined
        await request.body?.cancel()
        patchCalls++
        return HttpResponse.json({ id: 777 })
      }),
    )
    expect(
      await github.check(
        inspection,
        9,
        sha("9"),
        { status: "completed", success: true, summary: "Completed directly" },
        777,
      ),
    ).toBe(777)
    expect(listCalls).toBe(0)
    expect(patchCalls).toBe(1)

    expect(
      await github.check(inspection, 9, sha("9"), {
        status: "in_progress",
        summary: "Found on page 2",
      }),
    ).toBe(777)
    expect(listCalls).toBe(2)
    expect(patchCalls).toBe(2)
  } finally {
    interceptCheck777 = false
  }

  // mergeState() reaches a merged event on page 12 via Link rel="last"
  network.use(
    http.get(`${repo}/pulls/990`, () =>
      HttpResponse.json({
        number: 990,
        state: "closed",
        draft: false,
        merged: true,
        merge_commit_sha: null,
        user: { id: 100 },
        base: { ref: "master", repo: { id: 99 } },
        head: { sha: sha("9") },
      }),
    ),
    http.get(`${repo}/issues/990/events`, ({ request }) => {
      const page = Number(new URL(request.url).searchParams.get("page") ?? "1")
      if (page < 12) {
        return HttpResponse.json(
          Array.from({ length: 100 }, () => ({ event: "labeled", commit_id: null })),
          {
            headers:
              page === 1
                ? {
                    link: `<${repo}/issues/990/events?per_page=100&page=12>; rel="last"`,
                  }
                : undefined,
          },
        )
      }
      return HttpResponse.json([{ event: "merged", commit_id: sha("c") }])
    }),
  )
  expect(await github.mergeState(merger, 990)).toEqual({ merged: true, sha: sha("c") })

  const dispatchedPublishes: unknown[] = []
  let interceptPublish = true
  try {
    network.use(
      http.post(`${actions}/workflows/publish-cache.yml/dispatches`, async ({ request }) => {
        if (!interceptPublish) return undefined
        const body = z
          .object({ ref: z.string(), inputs: z.object({ publish: z.string() }) })
          .parse(await request.json())
        dispatchedPublishes.push(JSON.parse(body.inputs.publish))
        return new HttpResponse(null, { status: 204 })
      }),
    )
    await github.dispatchPublish({ ...inspection, branch: "main" }, candidate, sha("c"))
    await github.dispatchPublish(inspection, candidate, sha("c"))
    expect(dispatchedPublishes).toEqual([
      {
        repo: "example/packages",
        branch: "main",
        base_sha: candidate.base_sha,
        sha: sha("c"),
        pr: candidate.pr,
      },
      {
        repo: "example/packages",
        base_sha: candidate.base_sha,
        sha: sha("c"),
        pr: candidate.pr,
      },
    ])
  } finally {
    interceptPublish = false
  }
})

it("passes the four strict-branch-protection gate tests end-to-end", async () => {
  const strictRepo = `${origin}/repos/example/strict-packages`
  let baseSha = sha("a")
  type StrictPull = {
    author: number
    head: string
    tree: string
    mergeCommit: string | null
    mergeParents: string[]
    mergeTree: string
    sameRepo: boolean
    synced: boolean
    merged: boolean
    reviews: {
      id: number
      state: string
      commit_id: string | null
      user: { id: number; login: string }
    }[]
    resultTree?: string
    resultParent?: string
  }
  const strictPulls = new Map<number, StrictPull>()
  const strictChecks: {
    id: number
    app: { id: number }
    name: string
    head_sha: string
    external_id: string
    status: string
    conclusion?: string
    output: { summary: string; text?: string }
  }[] = []
  const mergedPrs: { pr: number; sha: string }[] = []
  const updatedBranches: { pr: number; expected_head_sha: string }[] = []
  const mergedCommits = new Map<string, { tree: string; parents: string[] }>()
  const mergeShas = new Map<number, string>()
  const publishes: unknown[] = []
  const publishFor = (repoId: string | undefined) =>
    runInDurableObject(stub(), (instance) => {
      const bindings: unknown = Reflect.get(instance, "env")
      if (typeof bindings !== "object" || bindings === null) {
        throw new TypeError("Missing Durable Object bindings")
      }
      Reflect.set(bindings, "PUBLISH_REPO_ID", repoId)
    })
  const mergeFailures = new Map<number, "before" | "after">()
  const commitFailures = new Map<string, number>()
  const hiddenMergeEvents = new Set<number>()
  const refusedMerges: { pr: number; reason: string }[] = []
  let interceptMerge: ((pr: number) => void) | undefined
  const latestCheck = (name: string, head: string) =>
    [...new Map(strictChecks.map((entry) => [entry.id, entry])).values()]
      .filter((entry) => entry.name === name && entry.head_sha === head)
      .at(-1)

  network.use(
    http.post(`${actions}/workflows/publish-cache.yml/dispatches`, async ({ request }) => {
      const body = z
        .object({ ref: z.string(), inputs: z.object({ publish: z.string() }) })
        .parse(await request.json())
      publishes.push({ ref: body.ref, publish: JSON.parse(body.inputs.publish) as unknown })
      return new HttpResponse(null, { status: 204 })
    }),
    http.post(`${origin}/app/installations/11/access_tokens`, () =>
      HttpResponse.json(
        { token: "strict-inspection", expires_at: new Date(Date.now() + 3_600_000).toISOString() },
        { status: 201 },
      ),
    ),
    http.post(`${origin}/app/installations/20/access_tokens`, () =>
      HttpResponse.json(
        { token: "strict-merge", expires_at: new Date(Date.now() + 3_600_000).toISOString() },
        { status: 201 },
      ),
    ),
    http.get(strictRepo, () =>
      HttpResponse.json({
        id: 100,
        full_name: "example/strict-packages",
        default_branch: "master",
      }),
    ),
    http.get(`${strictRepo}/git/ref/heads/master`, () =>
      HttpResponse.json({ object: { sha: baseSha } }),
    ),
    http.get(`${strictRepo}/pulls/:pr`, ({ params }) => {
      const pr = Number(params.pr)
      const row = strictPulls.get(pr)
      if (!row) return new HttpResponse(null, { status: 404 })
      return HttpResponse.json({
        number: pr,
        state: row.merged ? "closed" : "open",
        draft: false,
        merged: row.merged,
        user: { id: row.author },
        base: { ref: "master", repo: { id: 100 } },
        head: { sha: row.head, repo: { id: row.sameRepo ? 100 : 200 } },
      })
    }),
    http.get(`${strictRepo}/git/ref/pull/:pr/merge`, ({ params }) => {
      const row = strictPulls.get(Number(params.pr))
      if (!row?.mergeCommit) return new HttpResponse(null, { status: 404 })
      return HttpResponse.json({ object: { sha: row.mergeCommit } })
    }),
    http.get(`${strictRepo}/git/commits/:oid`, ({ params }) => {
      const oid = String(params.oid)
      const failures = commitFailures.get(oid) ?? 0
      if (failures > 0) {
        commitFailures.set(oid, failures - 1)
        return new HttpResponse(null, { status: 500 })
      }
      const merged = mergedCommits.get(oid)
      if (merged) {
        return HttpResponse.json({
          sha: oid,
          tree: { sha: merged.tree },
          parents: merged.parents.map((parent) => ({ sha: parent })),
        })
      }
      for (const row of strictPulls.values()) {
        if (row.head === oid) return HttpResponse.json({ sha: oid, tree: { sha: row.tree } })
        if (row.mergeCommit === oid) {
          return HttpResponse.json({
            sha: oid,
            tree: { sha: row.mergeTree },
            parents: row.mergeParents.map((parent) => ({ sha: parent })),
          })
        }
      }
      return new HttpResponse(null, { status: 404 })
    }),
    http.get(`${strictRepo}/compare/:range`, ({ params }) => {
      const range = String(params.range)
      const [base, head] = range.split("...")
      const row = [...strictPulls.values()].find((item) => item.head === head)
      return HttpResponse.json({
        status: row && row.synced && base === baseSha ? "ahead" : "diverged",
      })
    }),
    http.get(`${strictRepo}/commits/:head/check-runs`, ({ params, request }) => {
      const checkName = new URL(request.url).searchParams.get("check_name")
      const latest = new Map(strictChecks.map((entry) => [entry.id, entry]))
      return HttpResponse.json({
        check_runs: [...latest.values()].filter(
          (entry) => entry.head_sha === params.head && (!checkName || entry.name === checkName),
        ),
      })
    }),
    http.get(`${strictRepo}/check-runs/:id`, ({ params }) => {
      const checkId = Number(params.id)
      const found = strictChecks.findLast((entry) => entry.id === checkId)
      if (!found) return new HttpResponse(null, { status: 404 })
      return HttpResponse.json(found)
    }),
    http.post(`${strictRepo}/check-runs`, async ({ request }) => {
      const body = checkBody.parse(await request.json())
      const checkId = strictChecks.length + 500
      strictChecks.push({
        ...body,
        id: checkId,
        app: { id: Number(config.GITHUB_APP_ID) },
        head_sha: body.head_sha ?? "",
      })
      return HttpResponse.json({ id: checkId }, { status: 201 })
    }),
    http.patch(`${strictRepo}/check-runs/:id`, async ({ request, params }) => {
      const checkId = Number(params.id)
      const before = strictChecks.findLast((entry) => entry.id === checkId)
      const body = checkBody.parse(await request.json())
      strictChecks.push({
        ...before,
        ...body,
        id: checkId,
        app: { id: Number(config.GITHUB_APP_ID) },
        head_sha: body.head_sha ?? before?.head_sha ?? "",
      })
      return HttpResponse.json({ id: checkId })
    }),
    http.get(`${strictRepo}/issues/:pr/events`, ({ params }) => {
      const pr = Number(params.pr)
      const merged = mergeShas.get(pr)
      return HttpResponse.json(
        merged && !hiddenMergeEvents.has(pr)
          ? [
              { event: "merged", commit_id: merged },
              { event: "closed", commit_id: null },
            ]
          : [],
      )
    }),
    http.get(`${strictRepo}/pulls/:pr/reviews`, ({ params }) => {
      const row = strictPulls.get(Number(params.pr))
      return HttpResponse.json(row?.reviews ?? [])
    }),
    http.get(`${strictRepo}/collaborators/:login/permission`, ({ params }) =>
      HttpResponse.json({
        permission: params.login === "owner" ? "admin" : "write",
        user: { id: params.login === "owner" ? 500 : 501 },
      }),
    ),
    http.put(`${strictRepo}/pulls/:pr/update-branch`, async ({ params, request }) => {
      const body = z.object({ expected_head_sha: z.string() }).parse(await request.json())
      updatedBranches.push({ pr: Number(params.pr), expected_head_sha: body.expected_head_sha })
      return new HttpResponse(null, { status: 202 })
    }),
    http.put(`${strictRepo}/pulls/:pr/merge`, async ({ params, request }) => {
      const pr = Number(params.pr)
      const row = strictPulls.get(pr)
      if (!row) return new HttpResponse(null, { status: 404 })
      const body = z
        .object({ sha: z.string(), merge_method: z.literal("squash") })
        .parse(await request.json())
      interceptMerge?.(pr)
      // Branch protection as observed on GitHub: the required check must succeed on the PR
      // head (a check on refs/pull/<n>/merge is not counted), and strict mode refuses a head
      // that does not contain the current base.
      const required = latestCheck("vug/verified-merge-tree", body.sha)
      const refusal =
        body.sha !== row.head
          ? "Head branch was modified."
          : required?.conclusion !== "success" || required.app.id !== Number(config.GITHUB_APP_ID)
            ? 'Required status check "vug/verified-merge-tree" is expected.'
            : !row.synced || row.mergeParents[0] !== baseSha
              ? "Head branch is not up to date with the base branch."
              : undefined
      if (refusal) {
        refusedMerges.push({ pr, reason: refusal })
        return HttpResponse.json({ message: refusal }, { status: 405 })
      }
      if (mergeFailures.get(pr) === "before") {
        mergeFailures.delete(pr)
        return new HttpResponse(null, { status: 502 })
      }
      mergedPrs.push({ pr, sha: body.sha })
      const mergedSha = mergedShaOf(pr)
      mergedCommits.set(mergedSha, {
        tree: row.resultTree ?? row.tree,
        parents: [row.resultParent ?? baseSha],
      })
      mergeShas.set(pr, mergedSha)
      row.merged = true
      if (mergeFailures.get(pr) === "after") {
        mergeFailures.delete(pr)
        return new HttpResponse(null, { status: 502 })
      }
      return HttpResponse.json({ merged: true, sha: mergedSha })
    }),
  )

  const stateRows = () =>
    runInDurableObject(stub(), (_instance, state) => ({
      halted: state.storage.sql
        .exec<{ value: string }>("SELECT value FROM state WHERE key = 'merge_halted'")
        .toArray(),
      attempts: state.storage.sql
        .exec<{ attempt: string }>("SELECT attempt FROM merge_attempts")
        .toArray()
        .map((row) =>
          z
            .object({ failures: z.number(), sha: z.string().optional() })
            .parse(JSON.parse(row.attempt)),
        ),
    }))
  const alarmsUntil = async (done: () => Promise<boolean>, limit = 30) => {
    for (let index = 0; index < limit && !(await done()); index++) {
      if (!(await runDurableObjectAlarm(stub()))) break
    }
    return done()
  }
  const strictPull = (pr: number, prefix: string): StrictPull => {
    const head = `${prefix}${"1".repeat(39)}`
    const tree = `${prefix}${"2".repeat(39)}`
    return {
      author: 300 + pr,
      head,
      tree,
      mergeCommit: `${prefix}${"3".repeat(39)}`,
      mergeParents: [baseSha, head],
      mergeTree: tree,
      sameRepo: true,
      synced: true,
      merged: false,
      reviews: [],
    }
  }

  await runInDurableObject(stub(), (_instance, state) => {
    state.storage.sql.exec("DELETE FROM queue")
    state.storage.sql.exec("DELETE FROM authors")
    state.storage.sql.exec("DELETE FROM state")
    state.storage.sql.exec("DELETE FROM merge_attempts")
  })

  // Gate test 1: synchronized PR auto-merges without human review
  const pr10Head = sha("1")
  const pr10Tree = sha("b")
  const pr10Merge = sha("c")
  strictPulls.set(10, {
    author: 201,
    head: pr10Head,
    tree: pr10Tree,
    mergeCommit: null,
    mergeParents: [baseSha, pr10Head],
    mergeTree: pr10Tree,
    sameRepo: true,
    synced: true,
    merged: false,
    reviews: [],
  })
  expect((await event(10, true, 100)).status).toBe(202)
  await alarms(6)
  await completeLatestJob("auto_merge")
  await alarms(6)
  // GitHub has not computed the test merge commit yet: retry instead of dropping the merge
  expect(mergedPrs).toEqual([])
  expect((await entries()).find((row) => row.pr === 10)?.approvalPoll).toBeGreaterThan(0)
  await publishFor("100")
  strictPulls.get(10)!.mergeCommit = pr10Merge
  await runInDurableObject(stub(), (_instance, state) => {
    state.storage.sql.exec(
      "UPDATE queue SET entry = json_set(entry, '$.approvalPoll', 1) WHERE repo = 100 AND pr = 10",
    )
  })
  await alarms(6)
  expect(
    strictChecks.some(
      (entry) =>
        entry.name === "vug/verified-merge-tree" &&
        entry.head_sha === pr10Head &&
        entry.conclusion === "success",
    ),
  ).toBe(true)
  expect(
    strictChecks.some(
      (entry) => entry.name === "vug/verified-merge-tree" && entry.head_sha === pr10Merge,
    ),
  ).toBe(false)
  expect(mergedPrs).toEqual([{ pr: 10, sha: pr10Head }])
  expect(publishes).toEqual([
    {
      ref: config.MANAGEMENT_REF,
      publish: {
        repo: "example/strict-packages",
        branch: "master",
        base_sha: baseSha,
        sha: mergedShaOf(10),
        pr: 10,
      },
    },
  ])
  // The closed-PR webhook after the merge keeps the last decision instead of a failed notice
  expect(latestCheck("vug/merge-policy", pr10Head)?.conclusion).toBe("success")
  expect((await event(10, true, 100)).status).toBe(202)
  await alarms(6)
  expect((await entries()).find((row) => row.pr === 10)?.phase).toBe("inactive")
  // The merge attempt can resolve after the webhook and mark the closed entry dirty again
  await runInDurableObject(stub(), async (_instance, state) => {
    state.storage.sql.exec(
      "UPDATE queue SET entry = json_set(entry, '$.dirty', json('true')) WHERE repo = 100 AND pr = 10",
    )
    await state.storage.setAlarm(Date.now())
  })
  await alarms(6)
  expect(latestCheck("vug/merge-policy", pr10Head)?.conclusion).toBe("success")

  // Gate test 2: approval_change PR waits for owner approval on latest head, then merges
  await publishFor(undefined)
  const pr11Head = sha("2")
  const pr11Tree = sha("3")
  const pr11Merge = sha("4")
  strictPulls.set(11, {
    author: 202,
    head: pr11Head,
    tree: pr11Tree,
    mergeCommit: pr11Merge,
    mergeParents: [baseSha, pr11Head],
    mergeTree: pr11Tree,
    sameRepo: true,
    synced: true,
    merged: false,
    reviews: [],
  })
  expect((await event(11, true, 100)).status).toBe(202)
  await alarms(6)
  const review = "### Evaluated record changes\n\n| `source.url` | `-` | `https://example.test/a` |"
  await completeLatestJob("requires_approval", review)
  await alarms(6)
  expect(mergedPrs).toHaveLength(1)
  expect(latestCheck("vug/merge-policy", pr11Head)).toMatchObject({
    conclusion: "failure",
    output: { summary: "The candidate requires maintainer approval.", text: review },
  })
  expect(
    strictChecks.some(
      (entry) => entry.name === "vug/verified-merge-tree" && entry.head_sha === pr11Head,
    ),
  ).toBe(false)
  strictPulls.get(11)!.reviews.push({
    id: 1,
    state: "APPROVED",
    commit_id: pr11Head,
    user: { id: 500, login: "owner" },
  })
  await runInDurableObject(stub(), (_instance, state) => {
    state.storage.sql.exec(
      "UPDATE queue SET entry = json_set(entry, '$.approvalPoll', 1) WHERE repo = 100 AND pr = 11",
    )
  })
  await alarms(6)
  expect(
    strictChecks.some(
      (entry) =>
        entry.name === "vug/verified-merge-tree" &&
        entry.head_sha === pr11Head &&
        entry.conclusion === "success",
    ),
  ).toBe(true)
  expect(mergedPrs).toEqual([
    { pr: 10, sha: pr10Head },
    { pr: 11, sha: pr11Head },
  ])

  expect(publishes).toHaveLength(1)

  // Gate test 3: base branch advance rejects stale test merge commit, syncs head, re-inspects, and merges
  await publishFor("99")
  const pr12HeadOld = sha("5")
  const pr12TreeOld = sha("6")
  const pr12MergeOld = sha("7")
  strictPulls.set(12, {
    author: 203,
    head: pr12HeadOld,
    tree: pr12TreeOld,
    mergeCommit: pr12MergeOld,
    mergeParents: [baseSha, pr12HeadOld],
    mergeTree: pr12TreeOld,
    sameRepo: true,
    synced: true,
    merged: false,
    reviews: [],
  })
  const pr13HeadFork = sha("8")
  strictPulls.set(13, {
    author: 204,
    head: pr13HeadFork,
    tree: sha("9"),
    mergeCommit: null,
    mergeParents: [],
    mergeTree: sha("9"),
    sameRepo: false,
    synced: false,
    merged: false,
    reviews: [],
  })
  expect((await event(12, true, 100)).status).toBe(202)
  await alarms(6)
  await completeLatestJob("auto_merge")
  // Run until verified-merge-tree is published and mergePending is set, before squash runs
  await alarms(2)
  expect(
    strictChecks.some(
      (entry) =>
        entry.name === "vug/verified-merge-tree" &&
        entry.head_sha === pr12HeadOld &&
        entry.conclusion === "success",
    ),
  ).toBe(true)
  // Advance base branch before merge executes
  baseSha = sha("d")
  strictPulls.get(12)!.synced = false
  // Attempting pending merge with stale test merge commit must be rejected
  await alarms(2)
  expect(mergedPrs).toHaveLength(2)
  // Push webhook refreshes PR 12 (same-repo -> update-branch) and fork PR 13 (stays waiting_for_sync)
  expect((await event(13, true, 100)).status).toBe(202)
  expect((await event(undefined, true, 100, "push")).status).toBe(202)
  await alarms(8)
  expect(updatedBranches).toEqual([{ pr: 12, expected_head_sha: pr12HeadOld }])
  const queueStates = await entries()
  expect(queueStates.find((row) => row.pr === 12)?.phase).toBe("waiting_for_sync")
  expect(queueStates.find((row) => row.pr === 13)?.phase).toBe("waiting_for_sync")
  // Sync PR 12 head onto new base with a new test merge commit and re-inspect
  const pr12HeadNew = sha("e")
  const pr12TreeNew = sha("f")
  const pr12MergeNew = `1${"e".repeat(39)}`
  strictPulls.set(12, {
    ...strictPulls.get(12)!,
    head: pr12HeadNew,
    tree: pr12TreeNew,
    mergeCommit: pr12MergeNew,
    mergeParents: [baseSha, pr12HeadNew],
    mergeTree: pr12TreeNew,
    synced: true,
  })
  expect((await event(12, true, 100)).status).toBe(202)
  await alarms(6)
  await completeLatestJob("auto_merge")
  await alarms(6)
  expect(
    strictChecks.some(
      (entry) =>
        entry.name === "vug/verified-merge-tree" &&
        entry.head_sha === pr12HeadNew &&
        entry.conclusion === "success",
    ),
  ).toBe(true)
  expect(mergedPrs).toEqual([
    { pr: 10, sha: pr10Head },
    { pr: 11, sha: pr11Head },
    { pr: 12, sha: pr12HeadNew },
  ])

  expect(publishes).toHaveLength(1)

  // Base advances after the Worker verified the merge tree but before GitHub evaluates the
  // merge: strict protection refuses the stale head, nothing is merged, and the verified check
  // on the old head is revoked once the Worker sees the new base.
  strictPulls.set(20, strictPull(20, "4"))
  const pr20Head = strictPulls.get(20)!.head
  expect((await event(20, true, 100)).status).toBe(202)
  await alarms(6)
  await completeLatestJob("auto_merge")
  interceptMerge = (pr) => {
    if (pr !== 20) return
    baseSha = `4${"d".repeat(39)}`
    strictPulls.get(20)!.synced = false
    interceptMerge = undefined
  }
  await alarms(6)
  expect(refusedMerges).toContainEqual({
    pr: 20,
    reason: "Head branch is not up to date with the base branch.",
  })
  expect(mergedPrs).toHaveLength(3)
  expect(await stateRows()).toEqual({ halted: [], attempts: [] })
  expect((await event(undefined, true, 100, "push")).status).toBe(202)
  await alarms(8)
  expect(latestCheck("vug/verified-merge-tree", pr20Head)).toMatchObject({
    conclusion: "failure",
    output: { summary: expect.stringContaining("no longer matches") },
  })
  expect((await entries()).find((row) => row.pr === 20)?.phase).toBe("waiting_for_sync")

  // The merge API fails after GitHub merged and the merged commit cannot be read at first: the
  // persisted attempt survives eviction and the closed pull request, and is cleared only after
  // the merged commit is verified.
  strictPulls.set(21, strictPull(21, "5"))
  mergeFailures.set(21, "after")
  commitFailures.set(mergedShaOf(21), 2)
  expect((await event(21, true, 100)).status).toBe(202)
  await alarms(6)
  await completeLatestJob("auto_merge")
  expect(
    await alarmsUntil(async () => (await stateRows()).attempts.some((row) => row.failures > 0)),
  ).toBe(true)
  expect(mergedPrs.at(-1)).toEqual({ pr: 21, sha: strictPulls.get(21)!.head })
  await runInDurableObject(stub(), (_instance, state) => state.storage.deleteAlarm())
  await evictDurableObject(stub())
  expect((await stateRows()).attempts).toEqual([{ failures: 1, sha: mergedShaOf(21) }])
  expect((await event(21, true, 100)).status).toBe(202)
  expect(await alarmsUntil(async () => (await stateRows()).attempts.length === 0)).toBe(true)
  expect((await stateRows()).halted).toEqual([])

  // The merge API fails before anything merged: the attempt waits for the result to settle,
  // then the candidate is verified and merged again.
  strictPulls.set(22, strictPull(22, "6"))
  mergeFailures.set(22, "before")
  expect((await event(22, true, 100)).status).toBe(202)
  await alarms(6)
  await completeLatestJob("auto_merge")
  expect(await alarmsUntil(async () => (await stateRows()).attempts.length > 0)).toBe(true)
  await alarms(3)
  expect((await stateRows()).attempts).toHaveLength(1)
  expect(mergedPrs.filter((row) => row.pr === 22)).toEqual([])
  await runInDurableObject(stub(), (_instance, state) => {
    state.storage.sql.exec("UPDATE merge_attempts SET attempt = json_set(attempt, '$.started', 0)")
  })
  await alarms(10)
  expect(mergedPrs.filter((row) => row.pr === 22)).toHaveLength(1)
  expect(await stateRows()).toEqual({ halted: [], attempts: [] })

  // A Worker redeploy with a new MANAGEMENT_SHA during a run dispatches the candidate again
  // instead of reporting a management SHA mismatch.
  strictPulls.set(25, strictPull(25, "9"))
  expect((await event(25, true, 100)).status).toBe(202)
  expect(await alarmsUntil(async () => jobs.at(-1)?.candidate.pr === 25)).toBe(true)
  const stale = jobs.at(-1)!
  const staleCount = jobs.length
  stale.headSha = sha("e")
  stale.status = "completed"
  stale.conclusion = "cancelled"
  await runInDurableObject(stub(), (_instance, state) => {
    state.storage.sql.exec(
      `UPDATE queue SET entry = json_set(entry, '$.active.management', '${sha("e")}', '$.active.poll', 0) WHERE repo = 100 AND pr = 25`,
    )
  })
  expect(await alarmsUntil(async () => jobs.length > staleCount)).toBe(true)
  expect(jobs.at(-1)?.candidate.pr).toBe(25)
  expect(jobs.at(-1)?.candidate.id).not.toBe(stale.candidate.id)
  expect(latestCheck("vug/merge-policy", strictPulls.get(25)!.head)?.output.summary).not.toContain(
    "MANAGEMENT_SHA",
  )
  await completeLatestJob("auto_merge")
  expect(await alarmsUntil(async () => mergedPrs.some((row) => row.pr === 25))).toBe(true)

  // A completed decision from an earlier Worker deploy is not eligible: the candidate is
  // inspected again under the current MANAGEMENT_SHA before it can merge.
  strictPulls.set(26, strictPull(26, "d"))
  expect((await event(26, true, 100)).status).toBe(202)
  expect(await alarmsUntil(async () => jobs.at(-1)?.candidate.pr === 26)).toBe(true)
  await completeLatestJob("requires_approval")
  expect(
    await alarmsUntil(async () => (await entries()).find((row) => row.pr === 26)?.phase === "done"),
  ).toBe(true)
  const decidedCount = jobs.length
  await runInDurableObject(stub(), (_instance, state) => {
    state.storage.sql.exec(
      `UPDATE queue SET entry = json_set(entry, '$.outcome', 'auto_merge', '$.outcomeManagement', '${sha("e")}', '$.dirty', json('true')) WHERE repo = 100 AND pr = 26`,
    )
  })
  expect(await alarmsUntil(async () => jobs.length > decidedCount)).toBe(true)
  expect(jobs.at(-1)?.candidate.pr).toBe(26)
  expect(mergedPrs.some((row) => row.pr === 26)).toBe(false)
  await completeLatestJob("auto_merge")
  expect(await alarmsUntil(async () => mergedPrs.some((row) => row.pr === 26))).toBe(true)

  // A dispatch from an earlier deploy without a saved run id is recovered by the job ID
  // in its run name, so the slot does not leak.
  strictPulls.set(27, strictPull(27, "c"))
  expect((await event(27, true, 100)).status).toBe(202)
  expect(await alarmsUntil(async () => jobs.at(-1)?.candidate.pr === 27)).toBe(true)
  const orphan = jobs.at(-1)!
  const orphanCount = jobs.length
  orphan.headSha = sha("e")
  orphan.status = "completed"
  orphan.conclusion = "success"
  await runInDurableObject(stub(), (_instance, state) => {
    state.storage.sql.exec(
      `UPDATE queue SET entry = json_set(json_remove(entry, '$.active.run'), '$.active.management', '${sha("e")}', '$.active.poll', 0) WHERE repo = 100 AND pr = 27`,
    )
  })
  expect(await alarmsUntil(async () => jobs.length > orphanCount)).toBe(true)
  expect(jobs.at(-1)?.candidate.pr).toBe(27)
  expect(jobs.at(-1)?.candidate.id).not.toBe(orphan.candidate.id)
  await completeLatestJob("auto_merge")
  expect(await alarmsUntil(async () => mergedPrs.some((row) => row.pr === 27))).toBe(true)

  // An ambiguous dispatch whose run started at a different commit of the mutable ref is still
  // found by the job ID in its run name, so the slot is released with a redeploy notice instead
  // of leaking.
  strictPulls.set(28, strictPull(28, "f"))
  expect((await event(28, true, 100)).status).toBe(202)
  expect(await alarmsUntil(async () => jobs.at(-1)?.candidate.pr === 28)).toBe(true)
  const drifted = jobs.at(-1)!
  const driftedCount = jobs.length
  drifted.headSha = sha("d")
  drifted.status = "completed"
  drifted.conclusion = "success"
  await runInDurableObject(stub(), (_instance, state) => {
    state.storage.sql.exec(
      `UPDATE queue SET entry = json_set(json_remove(entry, '$.active.run'), '$.active.poll', 0) WHERE repo = 100 AND pr = 28`,
    )
  })
  expect(
    await alarmsUntil(async () => (await entries()).find((row) => row.pr === 28)?.phase === "done"),
  ).toBe(true)
  const driftedHead = strictPulls.get(28)!.head
  expect(
    await alarmsUntil(async () =>
      JSON.stringify(latestCheck("vug/merge-policy", driftedHead) ?? {}).includes(
        "Redeploy the Worker",
      ),
    ),
  ).toBe(true)
  expect(jobs).toHaveLength(driftedCount)
  expect(mergedPrs.some((row) => row.pr === 28)).toBe(false)

  // An ambiguous dispatch whose run GitHub never created expires after a bounded wait: the slot
  // is released and the candidate is dispatched again under a new job ID.
  strictPulls.set(29, strictPull(29, "b"))
  expect((await event(29, true, 100)).status).toBe(202)
  expect(await alarmsUntil(async () => jobs.at(-1)?.candidate.pr === 29)).toBe(true)
  const lost = jobs.pop()!
  const expire = (attempted: number) =>
    runInDurableObject(stub(), (_instance, state) => {
      state.storage.sql.exec(
        `UPDATE queue SET entry = json_set(json_remove(entry, '$.active.run'), '$.active.poll', 0, '$.active.attempted', ${attempted}) WHERE repo = 100 AND pr = 29`,
      )
    })
  await expire(Date.now() - 60_000)
  await alarms(3)
  expect((await entries()).find((row) => row.pr === 29)?.phase).toBe("running")
  expect(jobs.some((job) => job.candidate.pr === 29)).toBe(false)
  await expire(Date.now() - 16 * 60_000)
  expect(
    await alarmsUntil(async () =>
      jobs.some((job) => job.candidate.pr === 29 && job.candidate.id !== lost.candidate.id),
    ),
  ).toBe(true)
  await completeLatestJob("requires_approval")
  expect(
    await alarmsUntil(async () => (await entries()).find((row) => row.pr === 29)?.phase === "done"),
  ).toBe(true)

  // Gate test 4: post-merge parent/tree mismatch persists merge_halted and stops all subsequent merges
  await publishFor("100")
  const pr14Head = `2${"1".repeat(39)}`
  const pr14Tree = `2${"2".repeat(39)}`
  const pr14Merge = `2${"3".repeat(39)}`
  strictPulls.set(14, {
    author: 205,
    head: pr14Head,
    tree: pr14Tree,
    mergeCommit: pr14Merge,
    mergeParents: [baseSha, pr14Head],
    mergeTree: pr14Tree,
    sameRepo: true,
    synced: true,
    merged: false,
    reviews: [],
    resultTree: `2${"9".repeat(39)}`,
  })
  expect((await event(14, true, 100)).status).toBe(202)
  await alarms(6)
  await completeLatestJob("auto_merge")
  expect(
    await alarmsUntil(
      async () => latestCheck("vug/verified-merge-tree", pr14Head)?.conclusion === "failure",
    ),
  ).toBe(true)
  expect(mergedPrs).toHaveLength(9)

  expect(publishes).toHaveLength(1)

  // Verify merge_halted persists across Durable Object eviction
  await evictDurableObject(stub())
  const haltedRows = await runInDurableObject(stub(), (_instance, state) =>
    state.storage.sql
      .exec<{ value: string }>("SELECT value FROM state WHERE key = 'merge_halted'")
      .toArray(),
  )
  expect(haltedRows).toHaveLength(1)

  const pr15Head = `3${"1".repeat(39)}`
  const pr15Tree = `3${"2".repeat(39)}`
  const pr15Merge = `3${"3".repeat(39)}`
  strictPulls.set(15, {
    author: 206,
    head: pr15Head,
    tree: pr15Tree,
    mergeCommit: pr15Merge,
    mergeParents: [baseSha, pr15Head],
    mergeTree: pr15Tree,
    sameRepo: true,
    synced: true,
    merged: false,
    reviews: [],
  })
  expect((await event(15, true, 100)).status).toBe(202)
  await alarms(6)
  await completeLatestJob("auto_merge")
  await alarms(6)
  expect(mergedPrs).toHaveLength(9)
  expect(
    strictChecks.some(
      (entry) => entry.name === "vug/verified-merge-tree" && entry.head_sha === pr15Head,
    ),
  ).toBe(false)
  expect(latestCheck("vug/merge-policy", pr15Head)).toMatchObject({
    conclusion: "failure",
    output: { summary: expect.stringContaining("Merging is halted") },
  })

  // A merged pull request whose merge commit cannot be identified halts merging.
  await runInDurableObject(stub(), (_instance, state) => {
    state.storage.sql.exec("DELETE FROM state")
  })
  strictPulls.set(23, strictPull(23, "7"))
  mergeFailures.set(23, "after")
  hiddenMergeEvents.add(23)
  expect((await event(23, true, 100)).status).toBe(202)
  expect(await alarmsUntil(async () => jobs.at(-1)?.candidate.pr === 23)).toBe(true)
  await completeLatestJob("auto_merge")
  expect(await alarmsUntil(async () => (await stateRows()).halted.length > 0)).toBe(true)
  expect((await stateRows()).halted[0]?.value).toContain("merge commit is unknown")
  expect((await stateRows()).attempts).toEqual([])

  // A merged commit that stays unreadable halts merging after repeated failures.
  await runInDurableObject(stub(), (_instance, state) => {
    state.storage.sql.exec("DELETE FROM state")
  })
  strictPulls.set(24, strictPull(24, "8"))
  mergeFailures.set(24, "after")
  commitFailures.set(mergedShaOf(24), 10)
  expect((await event(24, true, 100)).status).toBe(202)
  expect(await alarmsUntil(async () => jobs.at(-1)?.candidate.pr === 24)).toBe(true)
  await completeLatestJob("auto_merge")
  expect(await alarmsUntil(async () => (await stateRows()).halted.length > 0)).toBe(true)
  expect((await stateRows()).halted[0]?.value).toContain("could not be read after 5 attempts")
  expect(mergedPrs.map((row) => row.pr)).toEqual([10, 11, 12, 21, 22, 25, 26, 27, 14, 23, 15, 24])
}, 60_000)

it("enforces path, method, body size, OIDC claim checks, binding validation, and alarm failure logs", async () => {
  expect((await worker.fetch("https://example.test/unknown")).status).toBe(404)
  expect((await worker.fetch("https://example.test/unknown", { method: "POST" })).status).toBe(404)
  expect((await worker.fetch("https://example.test/webhook")).status).toBe(405)
  expect((await worker.fetch("https://example.test/result")).status).toBe(405)

  const signWebhook = async (body: string) => {
    const encoder = new TextEncoder()
    const key = await crypto.subtle.importKey(
      "raw",
      encoder.encode(config.GITHUB_WEBHOOK_SECRET),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    )
    const signature = Buffer.from(
      await crypto.subtle.sign("HMAC", key, encoder.encode(body)),
    ).toString("hex")
    return `sha256=${signature}`
  }

  const ignoredPayload = JSON.stringify({ repository: { id: 99 } })
  expect(
    (
      await worker.fetch("https://example.test/webhook", {
        method: "POST",
        body: ignoredPayload,
        headers: {
          "x-hub-signature-256": await signWebhook(ignoredPayload),
          "x-github-event": "issues",
        },
      })
    ).status,
  ).toBe(204)

  const malformedJson = "{invalid"
  expect(
    (
      await worker.fetch("https://example.test/webhook", {
        method: "POST",
        body: malformedJson,
        headers: {
          "x-hub-signature-256": await signWebhook(malformedJson),
          "x-github-event": "pull_request",
        },
      })
    ).status,
  ).toBe(400)

  const missingPrPayload = JSON.stringify({ repository: { id: 99 } })
  expect(
    (
      await worker.fetch("https://example.test/webhook", {
        method: "POST",
        body: missingPrPayload,
        headers: {
          "x-hub-signature-256": await signWebhook(missingPrPayload),
          "x-github-event": "pull_request",
        },
      })
    ).status,
  ).toBe(400)

  expect(
    (
      await worker.fetch("https://example.test/webhook", {
        method: "POST",
        body: "x",
        headers: { "content-length": "not-a-number" },
      })
    ).status,
  ).toBe(400)

  expect(
    (
      await worker.fetch("https://example.test/result", {
        method: "POST",
        body: "x",
        headers: { "content-length": "not-a-number" },
      })
    ).status,
  ).toBe(400)

  expect(
    (
      await worker.fetch("https://example.test/webhook", {
        method: "POST",
        body: "x",
        headers: { "content-length": String(5 * 1024 * 1024 + 1) },
      })
    ).status,
  ).toBe(413)

  const streamedLargeWebhook = new ReadableStream<Uint8Array>({
    start(controller) {
      const chunk = new Uint8Array(1024 * 1024 + 1)
      for (let index = 0; index < 5; index++) controller.enqueue(chunk)
      controller.close()
    },
  })
  expect(
    (
      await worker.fetch("https://example.test/webhook", {
        method: "POST",
        body: streamedLargeWebhook,
        duplex: "half",
      } as RequestInit)
    ).status,
  ).toBe(413)

  expect(
    (
      await worker.fetch("https://example.test/result", {
        method: "POST",
        body: "x",
        headers: { "content-length": String(256 * 1024 + 1) },
      })
    ).status,
  ).toBe(413)

  const streamedLargeResult = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(new Uint8Array(256 * 1024 + 1))
      controller.close()
    },
  })
  expect(
    (
      await worker.fetch("https://example.test/result", {
        method: "POST",
        body: streamedLargeResult,
        duplex: "half",
      } as RequestInit)
    ).status,
  ).toBe(413)

  const baseClaims = {
    repository: config.MANAGEMENT_REPO,
    repository_id: config.MANAGEMENT_REPOSITORY_ID,
    sha: config.MANAGEMENT_SHA,
    workflow_sha: config.MANAGEMENT_SHA,
    workflow_ref: `${config.MANAGEMENT_REPO}/.github/workflows/merge-policy.yml@refs/heads/${config.MANAGEMENT_REF}`,
    event_name: "workflow_dispatch",
    run_id: "1",
    run_attempt: "1",
    runner_environment: "github-hosted",
  }
  const makeToken = async (
    overrides: Record<string, unknown>,
    options?: { issuer?: string; audience?: string; iatOffsetSec?: number; expOffsetSec?: number },
  ) => {
    const now = Math.floor(Date.now() / 1000)
    const iat = now + (options?.iatOffsetSec ?? 0)
    const exp = now + (options?.expOffsetSec ?? 300)
    return new SignJWT({ ...baseClaims, ...overrides })
      .setProtectedHeader({ alg: "RS256", kid: "test-jwk" })
      .setIssuer(options?.issuer ?? "https://token.actions.githubusercontent.com")
      .setAudience(options?.audience ?? "vug-gate-result")
      .setIssuedAt(iat)
      .setExpirationTime(exp)
      .sign(signing.privateKey)
  }

  const validToken = await makeToken({})
  expect(
    (
      await worker.fetch("https://example.test/result", {
        method: "POST",
        body: "{bad-json",
        headers: { authorization: `Bearer ${validToken}` },
      })
    ).status,
  ).toBe(400)

  const invalidTokens = await Promise.all([
    makeToken({}, { issuer: "https://evil.example.test" }),
    makeToken({}, { audience: "wrong-audience" }),
    makeToken({}, { iatOffsetSec: -660, expOffsetSec: 300 }),
    makeToken({}, { iatOffsetSec: -120, expOffsetSec: -60 }),
    makeToken({ repository: "example/other" }),
    makeToken({ repository_id: "999" }),
    makeToken({
      workflow_ref: "example/gate/.github/workflows/other.yml@refs/heads/master",
    }),
    makeToken({ workflow_sha: sha("f") }),
    makeToken({ sha: sha("f") }),
    makeToken({ event_name: "pull_request" }),
    makeToken({ run_attempt: "2" }),
    makeToken({ runner_environment: "self-hosted" }),
    makeToken({ run_id: "not-a-number" }),
    makeToken({ run_id: "0" }),
  ])
  for (const token of invalidTokens) {
    const response = await worker.fetch("https://example.test/result", {
      method: "POST",
      body: "{}",
      headers: { authorization: `Bearer ${token}` },
    })
    expect(response.status).toBe(401)
  }
  expect(
    (
      await worker.fetch("https://example.test/result", {
        method: "POST",
        body: "{}",
      })
    ).status,
  ).toBe(401)

  expect(() => parseEnv(config)).not.toThrow()
  const invalidBindings: [keyof Env, string, string][] = [
    ["TARGETS", "not-json", "TARGETS"],
    ["TARGETS", "[]", "TARGETS"],
    ["POLICY_DIGEST", "short", "POLICY_DIGEST"],
    ["MANAGEMENT_REPO", "invalid", "MANAGEMENT_REPO"],
    ["MANAGEMENT_REF", "", "MANAGEMENT_REF"],
    ["MANAGEMENT_SHA", "not-a-sha", "MANAGEMENT_SHA"],
    ["MANAGEMENT_REPOSITORY_ID", "abc", "MANAGEMENT_REPOSITORY_ID"],
    ["PUBLISH_REPO_ID", "example/packages", "PUBLISH_REPO_ID"],
    ["PUBLISH_REPO_ID", "0", "PUBLISH_REPO_ID"],
    ["MERGE_INSTALLATION", '{"repo_id":100}', "MERGE_INSTALLATION"],
    ["APPROVER_USER_IDS", '{"bad":true}', "APPROVER_USER_IDS"],
    ["RUNNING_PER_AUTHOR", "0", "RUNNING_PER_AUTHOR"],
    ["WAITING_PER_AUTHOR", "11", "WAITING_PER_AUTHOR"],
    ["RUNNING_TOTAL", "NaN", "RUNNING_TOTAL"],
    ["GITHUB_APP_ID", "abc", "GITHUB_APP_ID"],
    ["MERGE_APP_ID", config.GITHUB_APP_ID, "MERGE_APP_ID"],
    ["MERGE_APP_ID", "", "MERGE_APP_ID"],
    ["MERGE_APP_PRIVATE_KEY", "", "MERGE_APP_PRIVATE_KEY"],
  ]
  for (const [key, value, expectedName] of invalidBindings) {
    expect(() => parseEnv({ ...config, [key]: value })).toThrow(expectedName)
  }
  expect(() => parseEnv({ ...config, MERGE_APP_ID: undefined })).toThrow("MERGE_APP_ID")
  expect(() =>
    parseEnv({
      ...config,
      MERGE_INSTALLATION: undefined,
      MERGE_APP_ID: undefined,
      MERGE_APP_PRIVATE_KEY: undefined,
    }),
  ).not.toThrow()

  const alarmQueue = await openQueue("alarm-failure-log")
  snapshots.set(77, { author: 177, head: sha("7") })
  await intake(alarmQueue, 77)
  await alarms(6, alarmQueue)
  await setAmbiguousDispatch(alarmQueue, 77, 60_000)
  let failRuns = true
  network.use(
    http.get(`${actions}/workflows/merge-policy.yml/runs`, () =>
      failRuns ? new HttpResponse(null, { status: 503 }) : undefined,
    ),
  )
  const logged: string[] = []
  const originalLog = console.log
  console.log = (...args: unknown[]) => {
    logged.push(args.map(String).join(" "))
  }
  try {
    await expect(runDurableObjectAlarm(alarmQueue)).rejects.toThrow("returned 503")
  } finally {
    console.log = originalLog
    failRuns = false
  }
  const logEventSchema = z.object({ event: z.string(), error: z.string().optional() })
  expect(
    logged.some((line) => {
      try {
        const parsed = logEventSchema.safeParse(JSON.parse(line))
        return (
          parsed.success &&
          parsed.data.event === "tick_failed" &&
          Boolean(parsed.data.error?.includes("503"))
        )
      } catch {
        return false
      }
    }),
  ).toBe(true)
})

async function signPush(body: string) {
  const encoder = new TextEncoder()
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(config.GITHUB_WEBHOOK_SECRET),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  )
  const signature = Buffer.from(
    await crypto.subtle.sign("HMAC", key, encoder.encode(body)),
  ).toString("hex")
  return `sha256=${signature}`
}

it("isolates failing PR entries, retries rate-limited dispatches, queues multiple superseded heads, filters non-default pushes, garbage-collects inactive rows, and schedules authors fairly", async () => {
  // 1. Non-default branch push is ignored; default branch push only refreshes active rows
  const featurePush = JSON.stringify({
    ref: "refs/heads/feature",
    repository: { id: 99, default_branch: "master" },
  })
  const featureRes = await worker.fetch("https://example.test/webhook", {
    method: "POST",
    body: featurePush,
    headers: {
      "x-hub-signature-256": await signPush(featurePush),
      "x-github-event": "push",
    },
  })
  expect(featureRes.status).toBe(204)

  const tagPush = JSON.stringify({
    ref: "refs/tags/v1.0.0",
    repository: { id: 99 },
  })
  expect(
    (
      await worker.fetch("https://example.test/webhook", {
        method: "POST",
        body: tagPush,
        headers: {
          "x-hub-signature-256": await signPush(tagPush),
          "x-github-event": "push",
        },
      })
    ).status,
  ).toBe(204)

  const pushQueue = await openQueue("push-filter-gc")
  snapshots.set(81, { author: 181, head: sha("1") })
  snapshots.set(82, { author: 182, head: sha("2") })
  await intake(pushQueue, 81)
  await intake(pushQueue, 82)
  await alarms(2, pushQueue)
  // PR 81 is running, PR 82 is waiting. Close PR 82 so it becomes inactive immediately.
  closed.add(82)
  await intake(pushQueue, 82)
  await alarms(2, pushQueue)
  expect((await entries(pushQueue)).find((row) => row.pr === 82)?.phase).toBe("inactive")
  expect(
    (
      await pushQueue.fetch("https://example.test/intake", {
        method: "POST",
        body: JSON.stringify({ repo: 99 }),
      })
    ).status,
  ).toBe(202)
  const refreshFlags = await runInDurableObject(pushQueue, (_instance, state) =>
    state.storage.sql
      .exec<{ pr: number; refresh: number }>("SELECT pr, refresh FROM queue ORDER BY pr")
      .toArray(),
  )
  expect(refreshFlags).toEqual([
    { pr: 81, refresh: 1 },
    { pr: 82, refresh: 0 },
  ])

  // 2. Inactive row garbage collection after retention period and clean recreate on reopen
  await runInDurableObject(pushQueue, (_instance, state) => {
    state.storage.sql.exec(
      "UPDATE queue SET entry = json_set(entry, '$.updatedAt', ?) WHERE pr = 82",
      Date.now() - 8 * 24 * 60 * 60 * 1_000,
    )
  })
  await alarms(2, pushQueue)
  expect((await entries(pushQueue)).some((row) => row.pr === 82)).toBe(false)
  closed.delete(82)
  await intake(pushQueue, 82)
  await alarms(3, pushQueue)
  expect((await entries(pushQueue)).find((row) => row.pr === 82)?.phase).toBe("waiting")

  // 3. Head-of-line blocking immunity: broken PR check (404/422) or 503 does not block another repository's PR
  const holQueue = await openQueue("hol-isolation")
  snapshots.set(83, { author: 183, head: sha("3") })
  await intake(holQueue, 83)
  await alarms(2, holQueue)
  snapshots.set(83, { author: 183, head: sha("4") })
  await intake(holQueue, 83)

  const strictRepo = `${origin}/repos/example/strict-packages`
  let failPr83Check = true
  let failPr84Snapshot = true
  network.use(
    http.patch(`${repo}/check-runs/:id`, ({ request, params }) => {
      if (!failPr83Check) return undefined
      const id = Number(params.id)
      const before = checks.findLast((entry) => entry.id === id)
      if (before?.external_id === "99:83") {
        void request.body?.cancel()
        return new HttpResponse(null, { status: 404 })
      }
      return undefined
    }),
    http.get(`${repo}/pulls/84`, () =>
      failPr84Snapshot
        ? new HttpResponse(null, { status: 503 })
        : HttpResponse.json({
            number: 84,
            state: "open",
            draft: false,
            merged: false,
            user: { id: 184 },
            base: { ref: "master", repo: { id: 99 } },
            head: { sha: sha("8") },
          }),
    ),
    http.get(strictRepo, () =>
      HttpResponse.json({
        id: 100,
        full_name: "example/strict-packages",
        default_branch: "master",
      }),
    ),
    http.get(`${strictRepo}/pulls/85`, () =>
      HttpResponse.json({
        number: 85,
        state: "open",
        draft: false,
        merged: false,
        user: { id: 185 },
        base: { ref: "master", repo: { id: 100 } },
        head: { sha: sha("9"), repo: { id: 100 } },
      }),
    ),
    http.get(`${strictRepo}/git/ref/heads/master`, () =>
      HttpResponse.json({ object: { sha: sha("a") } }),
    ),
    http.get(`${strictRepo}/git/ref/pull/85/merge`, () => new HttpResponse(null, { status: 404 })),
    http.get(`${strictRepo}/git/commits/${sha("9")}`, () =>
      HttpResponse.json({ sha: sha("9"), tree: { sha: sha("b") } }),
    ),
    http.get(`${strictRepo}/compare/:range`, () => HttpResponse.json({ status: "ahead" })),
    http.get(`${strictRepo}/commits/:head/check-runs`, () => HttpResponse.json({ check_runs: [] })),
    http.post(`${strictRepo}/check-runs`, () => HttpResponse.json({ id: 985 }, { status: 201 })),
    http.patch(`${strictRepo}/check-runs/:id`, ({ params }) =>
      HttpResponse.json({ id: Number(params.id) }),
    ),
  )

  try {
    // Seed PR 84 with refresh = 1 failing with 503, and PR 85 on strict-packages (repo 100)
    snapshots.set(84, { author: 184, head: sha("8") })
    failPr84Snapshot = false
    await intake(holQueue, 84)
    failPr84Snapshot = true
    await runInDurableObject(holQueue, (_instance, state) => {
      state.storage.sql.exec("UPDATE queue SET refresh = 1 WHERE repo = 99 AND pr = 84")
    })
    expect(
      (
        await holQueue.fetch("https://example.test/intake", {
          method: "POST",
          body: JSON.stringify({ repo: 100, pr: 85 }),
        })
      ).status,
    ).toBe(202)
    const beforeJobs = jobs.length
    await alarms(10, holQueue)
    const dispatchedPrs = jobs.slice(beforeJobs).map((job) => job.candidate.pr)
    expect(dispatchedPrs).toContain(85)
    // Verify PR 83's permanent 404 superseded check was dropped rather than blocking the queue
    const pr83Raw = await runInDurableObject(holQueue, (_instance, state) =>
      state.storage.sql
        .exec<{ entry: string }>("SELECT entry FROM queue WHERE repo = 99 AND pr = 83")
        .toArray(),
    )
    const entrySchema = z.object({ superseded: z.unknown().optional() })
    const pr83Parsed = entrySchema.parse(JSON.parse(pr83Raw[0]?.entry ?? "{}"))
    expect(pr83Parsed.superseded).toBeUndefined()
  } finally {
    failPr83Check = false
    failPr84Snapshot = false
  }

  // Pre-dispatch snapshot 404 quarantines the active entry and promotes the next waiting PR
  const preDispatchQueue = await openQueue("pre-dispatch-quarantine")
  snapshots.set(94, { author: 294, head: sha("4") })
  snapshots.set(95, { author: 295, head: sha("5") })
  await intake(preDispatchQueue, 94)
  await intake(preDispatchQueue, 95)
  // Delete PR 94 snapshot so pre-dispatch snapshot() returns 404 once promoted
  await alarms(3, preDispatchQueue)
  snapshots.delete(94)
  const beforePreDispatchJobs = jobs.length
  await alarms(8, preDispatchQueue)
  expect((await entries(preDispatchQueue)).find((row) => row.pr === 94)?.phase).toBe("inactive")
  expect(jobs.slice(beforePreDispatchJobs).map((job) => job.candidate.pr)).toContain(95)

  // 4. Rate-limited workflow dispatch (403 with retry-after) retries instead of permanently failing
  const rateQueue = await openQueue("rate-limit-retry")
  snapshots.set(86, { author: 186, head: sha("6") })
  let rateLimitNextDispatch = true
  network.use(
    http.post(`${actions}/workflows/merge-policy.yml/dispatches`, () => {
      if (!rateLimitNextDispatch) return undefined
      rateLimitNextDispatch = false
      return new HttpResponse(null, {
        status: 403,
        headers: { "retry-after": "1" },
      })
    }),
  )
  await intake(rateQueue, 86)
  await alarms(5, rateQueue)
  expect((await entries(rateQueue)).find((row) => row.pr === 86)?.phase).toBe("running")
  await runInDurableObject(rateQueue, (_instance, state) => {
    state.storage.sql.exec(
      "UPDATE queue SET entry = json_set(entry, '$.active.poll', 0) WHERE pr = 86",
    )
  })
  await alarms(3, rateQueue)
  expect(jobs.at(-1)?.candidate.pr).toBe(86)

  // 5. Three rapid head updates without intervening ticks fail all superseded checks
  const multiHeadQueue = await openQueue("multi-superseded")
  const headA = `a${"1".repeat(39)}`
  const headB = `b${"1".repeat(39)}`
  const headC = `c${"1".repeat(39)}`
  snapshots.set(87, { author: 187, head: headA })
  await intake(multiHeadQueue, 87)
  await alarms(2, multiHeadQueue)
  expect(checks.some((entry) => entry.head_sha === headA && entry.status === "queued")).toBe(true)

  snapshots.set(87, { author: 187, head: headB })
  await intake(multiHeadQueue, 87)
  // Simulate headB already carrying a checkId before another head update occurs prior to superseded draining
  const headBCheck = checks.length + 50
  checks.push({
    id: headBCheck,
    name: "vug/merge-policy",
    head_sha: headB,
    external_id: "99:87",
    status: "queued",
    output: { summary: "Waiting" },
  })
  await runInDurableObject(multiHeadQueue, (_instance, state) => {
    state.storage.sql.exec(
      "UPDATE queue SET entry = json_set(entry, '$.checkId', ?) WHERE pr = 87",
      headBCheck,
    )
  })
  snapshots.set(87, { author: 187, head: headC })
  await intake(multiHeadQueue, 87)
  await alarms(6, multiHeadQueue)
  expect(
    checks.some(
      (entry) =>
        entry.head_sha === headA &&
        entry.output.summary === "A newer candidate replaced this result.",
    ),
  ).toBe(true)
  expect(
    checks.some(
      (entry) =>
        entry.head_sha === headB &&
        entry.output.summary === "A newer candidate replaced this result.",
    ),
  ).toBe(true)

  // Verify legacy single-object superseded format remains readable
  const headLegacy = `e${"1".repeat(39)}`
  const legacyCheck = checks.length + 50
  checks.push({
    id: legacyCheck,
    name: "vug/merge-policy",
    head_sha: headLegacy,
    external_id: "99:87",
    status: "queued",
    output: { summary: "Waiting" },
  })
  await runInDurableObject(multiHeadQueue, (_instance, state) => {
    state.storage.sql.exec(
      "UPDATE queue SET entry = json_set(entry, '$.superseded', json(?)) WHERE pr = 87",
      JSON.stringify({ head: headLegacy, checkId: legacyCheck }),
    )
  })
  await alarms(2, multiHeadQueue)
  expect(checks.findLast((entry) => entry.id === legacyCheck)?.output.summary).toBe(
    "A newer candidate replaced this result.",
  )

  // 6. Multi-author round-robin fairness (author B gets next slot over author A's second waiting PR)
  const fairQueue = await openQueue("fair-scheduling")
  const completeOnQueue = async (queue: ReturnType<typeof stub>, decision: Decision) => {
    const runNumber = jobs.length
    const job = jobs[runNumber - 1]
    if (!job) throw new Error("Missing dispatched job")
    expect(
      (
        await queue.fetch("https://example.test/result", {
          method: "POST",
          body: JSON.stringify({
            run: runNumber,
            report: { candidate: job.candidate, decision },
          }),
        })
      ).status,
    ).toBe(204)
    job.status = "completed"
    job.conclusion = "success"
  }
  snapshots.set(91, { author: 291, head: sha("1") })
  snapshots.set(92, { author: 291, head: sha("2") })
  snapshots.set(93, { author: 292, head: sha("3") })
  await intake(fairQueue, 91)
  await intake(fairQueue, 92)
  await intake(fairQueue, 93)
  await alarms(10, fairQueue)
  expect(jobs.at(-1)?.candidate.pr).toBe(91)
  await completeOnQueue(fairQueue, "auto_merge")
  await alarms(10, fairQueue)
  // Author 291 was just served, so Author 292 (PR 93) must be promoted before Author 291's PR 92
  expect(jobs.at(-1)?.candidate.pr).toBe(93)
  await completeOnQueue(fairQueue, "auto_merge")
  await alarms(10, fairQueue)
  expect(jobs.at(-1)?.candidate.pr).toBe(92)
}, 45_000)
