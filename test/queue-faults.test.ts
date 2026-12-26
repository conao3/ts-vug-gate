import { env } from "cloudflare:workers"
import { runDurableObjectAlarm, runInDurableObject } from "cloudflare:test"
import { setupNetwork } from "@msw/cloudflare"
import { http, HttpResponse } from "msw"
import { afterAll, beforeAll, beforeEach, expect, it } from "vitest"
import * as z from "zod"
import { FakeGitHub, handlers } from "./fake-github.ts"

type Fault = { method: string; path: RegExp; times: number; status: number; retryAfter?: number }

const network = setupNetwork()
let github = new FakeGitHub()
let fault: Fault | undefined
let hits = 0
beforeAll(() => {
  network.enable()
  network.use(
    http.all("https://api.github.com/*", ({ request }) => {
      if (!fault || fault.times <= 0 || request.method !== fault.method) return undefined
      if (!fault.path.test(new URL(request.url).pathname)) return undefined
      fault.times--
      hits++
      return new HttpResponse(null, {
        status: fault.status,
        headers: fault.retryAfter ? { "retry-after": String(fault.retryAfter) } : {},
      })
    }),
    ...handlers(() => github),
  )
})
afterAll(() => network.disable())

const entrySchema = z.object({
  pr: z.number(),
  phase: z.string(),
  failures: z.number().optional(),
  retryAt: z.number().optional(),
  mergePending: z.boolean().optional(),
})
let queues = 0
let queue = env.QUEUE.getByName("faults")
beforeEach(() => {
  github = new FakeGitHub()
  fault = undefined
  hits = 0
  queue = env.QUEUE.getByName(`faults-${++queues}`)
})

async function post(path: string, body: unknown) {
  const response = await queue.fetch(`https://queue.internal${path}`, {
    method: "POST",
    body: JSON.stringify(body),
  })
  await response.arrayBuffer()
  return response.status
}

async function webhook(pr?: number) {
  expect(await post("/intake", { repo: 100, pr })).toBe(202)
}

function read() {
  return runInDurableObject(queue, async (_instance, state) => ({
    entries: state.storage.sql
      .exec<{ entry: string }>("SELECT entry FROM queue ORDER BY pr")
      .toArray()
      .map((row) => entrySchema.parse(JSON.parse(row.entry))),
    alarm: await state.storage.getAlarm(),
  }))
}

async function tick(count: number) {
  for (let index = 0; index < count; index++) {
    if (!(await runDurableObjectAlarm(queue))) return
  }
}

// Make every scheduled retry due, as if its delay had passed.
function elapseRetry() {
  return runInDurableObject(queue, async (_instance, state) => {
    state.storage.sql.exec("UPDATE queue SET entry = json_replace(entry, '$.retryAt', 1)")
    await state.storage.setAlarm(Date.now() + 60_000)
  })
}

// Run PR 1 to an accepted decision that waits only for its merge.
async function untilMergePending() {
  await webhook(1)
  await tick(6)
  expect(await post("/result", github.report(1, "auto_merge"))).toBe(204)
  Object.assign(github.runs[0]!, { status: "completed", conclusion: "success" })
  for (let index = 0; index < 8; index++) {
    if ((await read()).entries.find((entry) => entry.pr === 1)?.mergePending) return
    await tick(1)
  }
  throw new Error("PR 1 never became ready to merge")
}

it("stops waking every second after a failed refresh recovers", async () => {
  github.open(1, 100)
  await webhook(1)
  await tick(6)
  expect(github.runs).toHaveLength(1)

  fault = { method: "GET", path: /\/pulls\/1$/, times: 1, status: 503 }
  await webhook()
  await tick(1)
  expect((await read()).entries).toMatchObject([{ failures: 1, retryAt: expect.any(Number) }])
  await elapseRetry()
  await tick(4)
  const { entries, alarm } = await read()
  expect(entries[0]).not.toHaveProperty("failures")
  expect(entries[0]).not.toHaveProperty("retryAt")
  expect(alarm! - Date.now()).toBeGreaterThan(30_000)
})

it.each([
  { status: 502, retryAfter: undefined },
  { status: 403, retryAfter: 120 },
])("retries a branch update after a transient $status", async ({ status, retryAfter }) => {
  github.open(1, 100, { containedBase: github.commit() })
  fault = { method: "PUT", path: /\/update-branch$/, times: 1, status, retryAfter }
  await webhook(1)
  await tick(4)
  expect(hits).toBe(1)
  expect(github.branchUpdates).toEqual([])
  await elapseRetry()
  await tick(4)
  expect(github.branchUpdates).toEqual([{ pr: 1, empty: false }])
  await webhook(1)
  await tick(6)
  expect(github.runs).toHaveLength(1)
})

it.each([403, 404, 409, 422])(
  "attempts a branch update once per base after a definitive %i",
  async (status) => {
    github.open(1, 100, { containedBase: github.commit() })
    fault = { method: "PUT", path: /\/update-branch$/, times: 100, status }
    await webhook(1)
    await tick(10)
    await webhook()
    await tick(10)
    expect(hits).toBe(1)
    expect((await read()).entries).toMatchObject([{ pr: 1, phase: "waiting_for_sync" }])

    github.base = github.commit()
    await webhook()
    await tick(10)
    expect(hits).toBe(2)
  },
)

it.each([403, 404, 503])(
  "does not let a merge preparation that keeps returning %i block other pull requests",
  async (status) => {
    github.open(1, 100)
    github.open(2, 101)
    await untilMergePending()
    fault = { method: "GET", path: /\/check-runs\/\d+$/, times: 1_000, status }
    await webhook(2)
    await tick(10)
    expect(hits).toBeGreaterThan(0)
    expect(github.merges).toEqual([])
    expect(github.runs.map((run) => run.job.pr)).toEqual([1, 2])
  },
)

it("merges after a transient merge preparation error", async () => {
  const { head } = github.open(1, 100)
  await untilMergePending()
  fault = { method: "GET", path: /\/check-runs\/\d+$/, times: 1, status: 503 }
  await tick(1)
  expect((await read()).entries).toMatchObject([{ failures: 1, mergePending: true }])
  await elapseRetry()
  await tick(1)
  expect(github.merges).toMatchObject([{ pr: 1, head }])
  expect((await read()).entries[0]).not.toHaveProperty("retryAt")
})

it("honours a long rate limit without quarantining the entry", async () => {
  github.open(1, 100)
  fault = { method: "POST", path: /\/check-runs$/, times: 6, status: 403, retryAfter: 3_600 }
  await webhook(1)
  for (let attempt = 1; attempt <= 6; attempt++) {
    await tick(1)
    expect(hits).toBe(attempt)
    const [entry] = (await read()).entries
    expect(entry).toMatchObject({ phase: "waiting", failures: 0 })
    expect(entry!.retryAt! - Date.now()).toBeGreaterThan(3_500_000)
    await elapseRetry()
  }
  await tick(6)
  expect(github.runs).toHaveLength(1)
})

it("caps the retry delay of other errors and quarantines the entry", async () => {
  github.open(1, 100)
  fault = { method: "POST", path: /\/check-runs$/, times: 5, status: 503, retryAfter: 3_600 }
  await webhook(1)
  for (let failures = 1; failures < 5; failures++) {
    await tick(1)
    const [entry] = (await read()).entries
    expect(entry).toMatchObject({ failures })
    expect(entry!.retryAt! - Date.now()).toBeLessThanOrEqual(300_000)
    await elapseRetry()
  }
  await tick(1)
  expect((await read()).entries).toMatchObject([{ phase: "inactive" }])
})
