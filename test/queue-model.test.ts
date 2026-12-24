import { env } from "cloudflare:workers"
import { runDurableObjectAlarm, runInDurableObject } from "cloudflare:test"
import { setupNetwork } from "@msw/cloudflare"
import * as fc from "fast-check"
import { afterAll, beforeAll, expect, it } from "vitest"
import * as z from "zod"
import type { Decision, Env } from "../src/protocol.ts"
import { FakeGitHub, handlers } from "./fake-github.ts"

declare global {
  namespace Cloudflare {
    interface Env extends WorkerEnv {}
  }
}
type WorkerEnv = Env

const network = setupNetwork()
let github = new FakeGitHub()
beforeAll(() => {
  network.enable()
  network.use(...handlers(() => github))
})
afterAll(() => network.disable())

const policyCheck = "vug/merge-policy"
const authors = new Map([
  [1, 100],
  [2, 100],
  [3, 100],
  [4, 101],
])
const entrySchema = z.object({
  pr: z.number(),
  author: z.number(),
  phase: z.string(),
  active: z.object({ run: z.number().optional() }).optional(),
  outcome: z.string().optional(),
  synced: z.boolean().optional(),
  empty: z.boolean().optional(),
  mergePending: z.boolean().optional(),
  verifiedCheckId: z.number().optional(),
})
let queues = 0

class Harness {
  readonly queue = env.QUEUE.getByName(`model-${++queues}`)
  // Candidates that a run reported as auto_merge, as "base head".
  readonly accepted = new Set<string>()

  async post(path: string, body: unknown) {
    const response = await this.queue.fetch(`https://queue.internal${path}`, {
      method: "POST",
      body: JSON.stringify(body),
    })
    await response.arrayBuffer()
    return response.status
  }

  async webhook(pr?: number) {
    expect(await this.post("/intake", { repo: 100, pr })).toBe(202)
  }

  async tick(count = 1) {
    for (let index = 0; index < count; index++) {
      if (!(await runDurableObjectAlarm(this.queue))) return
    }
  }

  // Make every poll of the run and approval timers due.
  elapse() {
    return runInDurableObject(this.queue, async (_instance, state) => {
      state.storage.sql.exec(
        "UPDATE queue SET entry = json_replace(entry, '$.active.poll', 0, '$.approvalPoll', 1)",
      )
      await state.storage.setAlarm(Date.now() + 60_000)
    })
  }

  read() {
    return runInDurableObject(this.queue, (_instance, state) => ({
      entries: state.storage.sql
        .exec<{ entry: string }>("SELECT entry FROM queue ORDER BY pr")
        .toArray()
        .map((row) => entrySchema.parse(JSON.parse(row.entry))),
      halted: state.storage.sql
        .exec<{ value: string }>("SELECT value FROM state WHERE key = 'merge_halted'")
        .toArray()
        .map((row) => z.object({ at: z.number() }).parse(JSON.parse(row.value)))[0],
    }))
  }

  async complete(decision: Decision) {
    const index = github.runs.findIndex((run) => run.status === "in_progress")
    const run = github.runs[index]
    if (!run) return
    const status = await this.post("/result", github.report(index + 1, decision))
    expect([204, 409]).toContain(status)
    if (status === 204 && decision === "auto_merge") {
      this.accepted.add(`${run.job.base_sha} ${run.job.head_sha}`)
    }
    run.status = "completed"
    run.conclusion = "success"
  }

  // Stop the alarms of this queue before another world answers its requests.
  dispose() {
    return runInDurableObject(this.queue, async (_instance, state) => {
      state.storage.sql.exec("DELETE FROM queue")
      state.storage.sql.exec("DELETE FROM merge_attempts")
      await state.storage.deleteAlarm()
    })
  }

  async resume() {
    const { halted } = await this.read()
    if (halted) expect(await this.post("/admin/resume", halted)).toBe(204)
  }

  // Halt merging through a merge whose result differs from the inspected candidate.
  async halt() {
    github.tamperNextMerge = true
    await this.webhook(4)
    await this.tick(6)
    await this.complete("auto_merge")
    await this.tick(8)
    expect((await this.read()).halted).toBeDefined()

    // An accepted, synchronized candidate stays unmerged during the halt.
    const merges = github.merges.length
    Object.assign(github.pull(1), { head: github.commit(), containedBase: github.base })
    await this.webhook(1)
    await this.tick(6)
    await this.complete("auto_merge")
    await this.tick(8)
    expect(github.merges).toHaveLength(merges)
  }

  async checkInvariants() {
    const { entries } = await this.read()
    expect(entries.filter((entry) => entry.active).length).toBeLessThanOrEqual(1)
    expect(github.runs.filter((run) => run.status === "in_progress").length).toBeLessThanOrEqual(1)
    for (const author of new Set(authors.values())) {
      expect(
        entries.filter((entry) => entry.author === author && entry.phase === "waiting").length,
      ).toBeLessThanOrEqual(1)
    }
    for (const entry of entries) {
      expect(entry.phase === "running").toBe(entry.active !== undefined)
      if (entry.phase === "empty") expect(entry).toMatchObject({ empty: true, synced: false })
      if (entry.mergePending) {
        expect(entry).toMatchObject({
          phase: "done",
          outcome: "auto_merge",
          synced: true,
          verifiedCheckId: expect.any(Number),
        })
      }
    }
    for (const { base, head } of github.merges) expect(this.accepted).toContain(`${base} ${head}`)
    for (const check of github.checks) {
      if (check.conclusion !== "success") continue
      expect([...this.accepted].some((candidate) => candidate.endsWith(check.head_sha))).toBe(true)
    }
    expect(github.branchUpdates.filter((update) => update.empty)).toEqual([])
  }
}

const pr = fc.constantFrom(...authors.keys())
const operation = fc.oneof(
  { weight: 4, arbitrary: fc.record({ kind: fc.constant("webhook" as const), pr }) },
  { weight: 2, arbitrary: fc.record({ kind: fc.constant("push" as const), pr }) },
  { weight: 1, arbitrary: fc.record({ kind: fc.constant("toggleOpen" as const), pr }) },
  { weight: 1, arbitrary: fc.record({ kind: fc.constant("toggleEmpty" as const), pr }) },
  { weight: 1, arbitrary: fc.record({ kind: fc.constant("advanceBase" as const) }) },
  {
    weight: 8,
    arbitrary: fc.record({
      kind: fc.constant("tick" as const),
      count: fc.integer({ min: 1, max: 6 }),
    }),
  },
  {
    weight: 5,
    arbitrary: fc.record({
      kind: fc.constant("complete" as const),
      decision: fc.constantFrom<Decision>("auto_merge", "auto_merge", "reject", "incomplete"),
    }),
  },
  { weight: 1, arbitrary: fc.record({ kind: fc.constant("replay" as const), run: fc.nat(20) }) },
  { weight: 2, arbitrary: fc.record({ kind: fc.constant("elapse" as const) }) },
  { weight: 1, arbitrary: fc.record({ kind: fc.constant("tamper" as const) }) },
  { weight: 1, arbitrary: fc.record({ kind: fc.constant("resume" as const) }) },
)
type Operation = typeof operation extends fc.Arbitrary<infer Value> ? Value : never

async function apply(harness: Harness, step: Operation): Promise<void> {
  switch (step.kind) {
    case "webhook":
      await harness.webhook(step.pr)
      break
    case "push": {
      const pull = github.pull(step.pr)
      if (pull.merged) break
      Object.assign(pull, { head: github.commit(), containedBase: github.base, empty: false })
      await harness.webhook(step.pr)
      break
    }
    case "toggleOpen": {
      const pull = github.pull(step.pr)
      if (!pull.merged) pull.open = !pull.open
      await harness.webhook(step.pr)
      break
    }
    case "toggleEmpty": {
      const pull = github.pull(step.pr)
      if (pull.merged) break
      Object.assign(pull, { head: github.commit(), empty: !pull.empty })
      await harness.webhook(step.pr)
      break
    }
    case "advanceBase":
      github.base = github.commit()
      await harness.webhook()
      break
    case "tick":
      await harness.tick(step.count)
      break
    case "complete":
      await harness.complete(step.decision)
      break
    case "replay": {
      const run = github.runs[step.run]
      if (run?.status !== "completed") break
      const { entries } = await harness.read()
      if (entries.some((entry) => entry.active?.run === step.run + 1)) break
      const status = await harness.post("/result", github.report(step.run + 1, "auto_merge"))
      expect(status).toBe(409)
      break
    }
    case "elapse":
      await harness.elapse()
      break
    case "tamper":
      github.tamperNextMerge = true
      break
    case "resume":
      await harness.resume()
      break
  }
}

function reset() {
  github = new FakeGitHub()
  for (const [number, author] of authors) github.open(number, author)
  return new Harness()
}

it("keeps the queue invariants for arbitrary event orders and drains every pull request", async () => {
  await fc.assert(
    fc.asyncProperty(
      fc.boolean(),
      fc.array(operation, { minLength: 5, maxLength: 30 }),
      async (halted, steps) => {
        const harness = reset()
        if (halted) await harness.halt()
        for (const step of steps) {
          const before = { halted: (await harness.read()).halted, merges: github.merges.length }
          await apply(harness, step)
          await harness.checkInvariants()
          if (before.halted) expect(github.merges).toHaveLength(before.merges)
        }

        // Without further interference every open pull request with commits merges.
        github.tamperNextMerge = false
        for (const number of authors.keys()) {
          const pull = github.pull(number)
          if (pull.merged) continue
          // A new head replaces a rejected or incomplete decision.
          Object.assign(pull, { head: github.commit(), containedBase: github.base, open: true })
          await harness.webhook(number)
        }
        const settled = () => [...github.pulls.values()].every((pull) => pull.merged || pull.empty)
        for (let round = 0; round < 60 && !settled(); round++) {
          await harness.resume()
          await harness.webhook()
          await harness.tick(12)
          for (const [number, pull] of github.pulls) if (!pull.merged) await harness.webhook(number)
          await harness.complete("auto_merge")
          await harness.elapse()
          await harness.checkInvariants()
        }
        expect(settled()).toBe(true)
        await harness.dispose()
      },
    ),
    { numRuns: 30, seed: 20261224, endOnFailure: true },
  )
}, 120_000)

it("stops an empty pull request without updating its branch and resumes it after a push", async () => {
  const harness = reset()
  const pull = github.pull(1)
  pull.empty = true
  await harness.webhook(1)
  await harness.tick(8)
  expect((await harness.read()).entries).toMatchObject([{ pr: 1, phase: "empty" }])
  expect(github.latestCheck(policyCheck, pull.head)).toMatchObject({
    status: "completed",
    conclusion: "failure",
    output: { summary: expect.stringContaining("no commits to merge") },
  })
  expect(github.branchUpdates).toEqual([])
  expect(github.runs).toEqual([])

  Object.assign(pull, { empty: false, head: github.commit() })
  await harness.webhook(1)
  await harness.tick(6)
  expect(github.runs).toHaveLength(1)

  // A running candidate that becomes empty releases its slot.
  Object.assign(pull, { empty: true, head: github.commit() })
  await harness.webhook(1)
  await harness.elapse()
  await harness.tick(3)
  await harness.elapse()
  await harness.tick(8)
  expect((await harness.read()).entries).toMatchObject([{ pr: 1, phase: "empty" }])
  expect(github.branchUpdates).toEqual([])
})
