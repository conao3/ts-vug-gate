import { DurableObject } from "cloudflare:workers"
import * as z from "zod"
import {
  GitHub,
  GithubError,
  MergeMismatchError,
  UnverifiedMergeError,
  verifiedMergeTreeCheck,
  workflow,
} from "./github.ts"
import {
  candidateSchema,
  decisionSchema,
  dispatchSchema,
  id,
  managementRef,
  managementSha,
  oid,
  publishRepoId,
  queueLimit,
  reportSchema,
  sameCandidate,
  targetSchema,
  targets,
} from "./protocol.ts"
import type { Decision, Env, QueueLimitKey, Report, Target } from "./protocol.ts"

const checkRefSchema = z.object({ head: oid, checkId: id })
type CheckRef = z.infer<typeof checkRefSchema>
const checkRefsSchema = z
  .union([checkRefSchema, z.array(checkRefSchema)])
  .transform((value): CheckRef[] => (Array.isArray(value) ? value : [value]))

const activeSchema = z.object({
  job: dispatchSchema,
  attempted: z.number().optional(),
  management: oid.optional(),
  run: id.optional(),
  poll: z.number(),
  cancelled: z.boolean().optional(),
  result: decisionSchema.optional(),
  review: z.string().optional(),
})
const entrySchema = z.object({
  target: targetSchema,
  pr: id,
  author: id,
  head: oid,
  candidate: candidateSchema.nullable(),
  phase: z.enum([
    "waiting",
    "deferred",
    "running",
    "done",
    "inactive",
    "waiting_for_sync",
    "empty",
  ]),
  queued: z.number(),
  updatedAt: z.number().optional(),
  failures: z.number().int().nonnegative().optional(),
  retryAt: z.number().optional(),
  active: activeSchema.optional(),
  dirty: z.boolean(),
  synced: z.boolean().optional(),
  empty: z.boolean().optional(),
  sameRepo: z.boolean().optional(),
  syncAttempted: oid.optional(),
  checkId: id.optional(),
  verifiedCheckId: id.optional(),
  superseded: checkRefsSchema.optional(),
  staleVerified: checkRefsSchema.optional(),
  outcome: decisionSchema.optional(),
  outcomeManagement: oid.optional(),
  review: z.string().optional(),
  managementShaMismatch: z.boolean().optional(),
  mergePending: z.boolean().optional(),
  merged: z.boolean().optional(),
  approvalPoll: z.number().optional(),
})
const attemptSchema = z.object({
  target: targetSchema,
  candidate: candidateSchema,
  started: z.number(),
  sha: oid.optional(),
  failures: z.number(),
})
const haltSchema = z.object({
  repo: z.string(),
  pr: id,
  sha: oid.optional(),
  reason: z.string(),
  at: z.number(),
})
type Halt = z.infer<typeof haltSchema>
type Attempt = z.infer<typeof attemptSchema>
type Active = z.infer<typeof activeSchema>
type Entry = z.infer<typeof entrySchema>
type Snapshot = Awaited<ReturnType<GitHub["snapshot"]>>
const intakeSchema = z.object({ repo: id, pr: id.optional() })
const resumeSchema = z.strictObject({ at: z.number() })
const completionSchema = z.object({ run: id, report: reportSchema })
const TICK = 1_000
const POLL = 60_000
const APPROVAL_POLL = 5 * POLL
const ATTEMPT_RETRY = 10 * TICK
const ATTEMPT_SETTLE = 2 * POLL
const ATTEMPT_FAILURES = 5
const DISPATCH_EXPIRY = 15 * POLL
const ENTRY_MAX_FAILURES = 5
const ENTRY_RETRY_BASE = 5 * TICK
const ENTRY_RETRY_MAX = 5 * POLL
const INACTIVE_RETENTION_MS = 7 * 24 * 60 * 60 * 1_000
const haltedNotice = {
  status: "completed",
  success: false,
  summary:
    "Merging is halted: a merge result differed from the inspected candidate or could not be verified.",
} as const
const staleVerifiedSummary =
  "The verified merge tree no longer matches the current base or head; merging requires a new verification."

function checkNotice(entry: Entry, approved = false) {
  switch (entry.phase) {
    case "waiting":
      return { status: "queued", summary: "Waiting for a build slot." } as const
    case "deferred":
      return {
        status: "completed",
        summary: "Deferred: this author already has a waiting pull request.",
      } as const
    case "running":
      return { status: "in_progress", summary: "Checking the current candidate." } as const
    case "inactive":
      return {
        status: "completed",
        summary: "The pull request is closed, draft, or targets another branch.",
      } as const
    case "waiting_for_sync":
      return {
        status: "completed",
        summary: "Waiting for the pull request branch to sync with the base branch.",
      } as const
    case "empty":
      return {
        status: "completed",
        summary: "The pull request has no commits to merge: the base branch contains its head.",
      } as const
    case "done":
      return {
        status: "completed",
        success: entry.outcome === "auto_merge" || approved,
        summary: {
          auto_merge: "All required checks passed.",
          incomplete: entry.managementShaMismatch
            ? "The management workflow commit differs from MANAGEMENT_SHA. Redeploy the Worker for the current management branch."
            : "One or more required checks did not complete.",
          reject: "The candidate failed the merge policy.",
          requires_approval: approved
            ? "A repository administrator approved the inspected candidate."
            : "The candidate requires maintainer approval.",
        }[entry.outcome ?? "incomplete"],
        text: entry.review,
      } as const
    default:
      throw new Error("Invalid queue phase")
  }
}

function sameSnapshot(entry: Entry, next: Snapshot) {
  return (
    entry.head === next.head &&
    entry.author === next.author &&
    (entry.synced ?? true) === next.synced &&
    (entry.empty ?? false) === next.empty &&
    (entry.candidate && next.candidate
      ? sameCandidate(entry.candidate, next.candidate)
      : entry.candidate === next.candidate)
  )
}

function appendCheckRef(existing: CheckRef[] | undefined, item?: CheckRef): CheckRef[] | undefined {
  const list = [...(existing ?? [])]
  if (
    item &&
    !list.some((current) => current.head === item.head && current.checkId === item.checkId)
  ) {
    list.push(item)
  }
  return list.length > 0 ? list : undefined
}

function dropFirstCheckRef(existing: CheckRef[] | undefined): CheckRef[] | undefined {
  if (!existing || existing.length <= 1) return undefined
  return existing.slice(1)
}

function isPermanentClientError(error: unknown): error is GithubError {
  return (
    error instanceof GithubError && !error.rateLimited && [403, 404, 422].includes(error.status)
  )
}

function rateLimitDelay(error: GithubError) {
  return (error.retryAfter ?? 60) * 1_000
}

function retryReady(entry: Entry, now: number) {
  return entry.retryAt === undefined || entry.retryAt <= now
}

export class MergeQueue extends DurableObject<Env> {
  private readonly github: GitHub
  private serial: Promise<unknown> = Promise.resolve()

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env)
    this.github = new GitHub(env)
    ctx.storage.sql.exec(
      "CREATE TABLE IF NOT EXISTS queue (repo INTEGER, pr INTEGER, refresh INTEGER NOT NULL DEFAULT 0, entry TEXT NOT NULL, PRIMARY KEY (repo, pr))",
    )
    ctx.storage.sql.exec(
      "CREATE TABLE IF NOT EXISTS authors (id INTEGER PRIMARY KEY, last_served INTEGER NOT NULL)",
    )
    ctx.storage.sql.exec(
      "CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    )
    ctx.storage.sql.exec(
      "CREATE TABLE IF NOT EXISTS merge_attempts (repo INTEGER, pr INTEGER, attempt TEXT NOT NULL, PRIMARY KEY (repo, pr))",
    )
  }

  private mergeAttempt() {
    const row = this.ctx.storage.sql
      .exec<{ attempt: string }>("SELECT attempt FROM merge_attempts ORDER BY repo, pr LIMIT 1")
      .toArray()[0]
    return row ? attemptSchema.parse(JSON.parse(row.attempt)) : undefined
  }

  private saveAttempt(attempt: Attempt) {
    this.ctx.storage.sql.exec(
      "INSERT INTO merge_attempts (repo, pr, attempt) VALUES (?, ?, ?) ON CONFLICT (repo, pr) DO UPDATE SET attempt = excluded.attempt",
      attempt.target.repo_id,
      attempt.candidate.pr,
      JSON.stringify(attempt),
    )
  }

  private clearAttempt(attempt: Attempt) {
    this.ctx.storage.sql.exec(
      "DELETE FROM merge_attempts WHERE repo = ? AND pr = ?",
      attempt.target.repo_id,
      attempt.candidate.pr,
    )
  }

  private mergeHalt() {
    const row = this.ctx.storage.sql
      .exec<{ value: string }>("SELECT value FROM state WHERE key = 'merge_halted'")
      .toArray()[0]
    return row ? haltSchema.parse(JSON.parse(row.value)) : null
  }

  private isMergeHalted() {
    return (
      this.ctx.storage.sql
        .exec<{ value: string }>("SELECT value FROM state WHERE key = 'merge_halted'")
        .toArray().length > 0
    )
  }

  private haltMerges(detail: Omit<Halt, "at">) {
    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec(
        "INSERT INTO state (key, value) VALUES ('merge_halted', ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        JSON.stringify({ ...detail, at: Date.now() }),
      )
      this.ctx.storage.sql.exec(
        "UPDATE queue SET entry = json_set(entry, '$.dirty', json('true'), '$.mergePending', json('false'))",
      )
    })
    console.log(JSON.stringify({ event: "merge_halted", ...detail }))
  }

  private runSerial<T>(action: () => Promise<T>) {
    const result = this.serial.then(action)
    this.serial = result.catch(() => undefined)
    return result
  }

  private entries() {
    return this.ctx.storage.sql
      .exec<{ entry: string }>("SELECT entry FROM queue")
      .toArray()
      .map((row) => entrySchema.parse(JSON.parse(row.entry)))
      .toSorted((left, right) => left.queued - right.queued || left.pr - right.pr)
  }

  private save(entry: Entry) {
    const normalized: Entry = {
      ...entry,
      superseded: entry.superseded?.length ? entry.superseded : undefined,
      staleVerified: entry.staleVerified?.length ? entry.staleVerified : undefined,
      updatedAt: entry.updatedAt ?? Date.now(),
    }
    this.ctx.storage.sql.exec(
      "INSERT INTO queue (repo, pr, entry) VALUES (?, ?, ?) ON CONFLICT (repo, pr) DO UPDATE SET entry = excluded.entry",
      normalized.target.repo_id,
      normalized.pr,
      JSON.stringify(normalized),
    )
  }

  private quarantine(entry: Entry, stage: string, error: unknown) {
    this.ctx.storage.sql.exec(
      "UPDATE queue SET refresh = 0 WHERE repo = ? AND pr = ?",
      entry.target.repo_id,
      entry.pr,
    )
    this.save({
      ...entry,
      phase: "inactive",
      candidate: null,
      active: undefined,
      dirty: false,
      superseded: undefined,
      staleVerified: undefined,
      mergePending: false,
      approvalPoll: undefined,
      failures: undefined,
      retryAt: undefined,
      updatedAt: Date.now(),
    })
    console.log(
      JSON.stringify({
        event: "entry_quarantined",
        repo: entry.target.repo,
        pr: entry.pr,
        stage,
        error: String(error),
      }),
    )
  }

  private backoffEntry(entry: Entry, stage: string, error: unknown) {
    // A rate limit says nothing about the entry, so it does not count toward quarantine.
    const rateLimited = error instanceof GithubError && error.rateLimited
    const failures = (entry.failures ?? 0) + (rateLimited ? 0 : 1)
    if (!rateLimited && failures >= ENTRY_MAX_FAILURES) {
      this.quarantine(entry, stage, error)
      return TICK
    }
    const delay = rateLimited
      ? rateLimitDelay(error)
      : error instanceof GithubError && error.retryAfter !== undefined
        ? Math.min(ENTRY_RETRY_MAX, error.retryAfter * 1_000)
        : Math.min(ENTRY_RETRY_MAX, ENTRY_RETRY_BASE * 2 ** (failures - 1))
    this.save({
      ...entry,
      failures,
      retryAt: Date.now() + delay,
      updatedAt: Date.now(),
    })
    console.log(
      JSON.stringify({
        event: "entry_retry_scheduled",
        repo: entry.target.repo,
        pr: entry.pr,
        stage,
        failures,
        delayMs: delay,
        error: String(error),
      }),
    )
    return TICK
  }

  private garbageCollect(entries: Entry[], now: number) {
    let deleted = false
    for (const entry of entries) {
      const updatedAt = entry.updatedAt ?? entry.queued
      if (
        entry.phase === "inactive" &&
        !entry.dirty &&
        !entry.active &&
        !entry.mergePending &&
        !entry.superseded?.length &&
        !entry.staleVerified?.length &&
        now - updatedAt >= INACTIVE_RETENTION_MS
      ) {
        this.ctx.storage.sql.exec(
          "DELETE FROM queue WHERE repo = ? AND pr = ? AND refresh = 0",
          entry.target.repo_id,
          entry.pr,
        )
        deleted = true
      }
    }
    return deleted
  }

  private limit(key: QueueLimitKey) {
    return queueLimit(this.env, key)
  }

  private async wake(delay: number) {
    const when = Date.now() + Math.max(TICK, delay)
    const previous = await this.ctx.storage.getAlarm()
    if (previous === null || previous > when) await this.ctx.storage.setAlarm(when)
  }

  private replace(target: Target, pr: number, next: Snapshot) {
    this.ctx.storage.transactionSync(() => {
      const entries = this.entries()
      const prior = entries.find(
        (entry) => entry.target.repo_id === target.repo_id && entry.pr === pr,
      )
      if (prior && sameSnapshot(prior, next)) return
      const authorWaiting = entries.filter(
        (entry) => entry.author === next.author && entry.phase === "waiting" && entry !== prior,
      ).length
      const changedHead = prior?.head !== next.head
      const nextSuperseded =
        changedHead &&
        prior?.checkId &&
        (prior.phase === "waiting" ||
          prior.phase === "running" ||
          prior.outcome === "auto_merge" ||
          prior.outcome === "requires_approval")
          ? { head: prior.head, checkId: prior.checkId }
          : undefined
      const superseded = appendCheckRef(prior?.superseded, nextSuperseded)
      const nextStaleVerified =
        prior?.verifiedCheckId && (!next.merged || this.isMergeHalted())
          ? { head: prior.head, checkId: prior.verifiedCheckId }
          : undefined
      const staleVerified = appendCheckRef(prior?.staleVerified, nextStaleVerified)
      const phase = prior?.active
        ? "running"
        : !next.candidate
          ? "inactive"
          : !next.synced
            ? next.empty
              ? "empty"
              : "waiting_for_sync"
            : authorWaiting >= this.limit("WAITING_PER_AUTHOR")
              ? "deferred"
              : "waiting"
      this.save({
        target,
        pr,
        author: next.author,
        head: next.head,
        candidate: next.candidate,
        phase,
        dirty: !next.merged,
        merged: next.merged || undefined,
        synced: next.synced,
        empty: next.empty || undefined,
        sameRepo: next.sameRepo,
        queued: prior?.queued ?? Date.now(),
        updatedAt: Date.now(),
        failures: undefined,
        retryAt: undefined,
        active: prior?.active ? { ...prior.active, poll: 0 } : undefined,
        checkId: changedHead ? undefined : prior?.checkId,
        superseded,
        staleVerified,
      })
    })
  }

  private async intake(repo: number, pr?: number) {
    const target = targets(this.env).find((entry) => entry.repo_id === repo)
    if (!target) return new Response(null, { status: 204 })
    if (pr === undefined) {
      await this.wake(TICK)
      this.ctx.storage.sql.exec(
        "UPDATE queue SET refresh = 1 WHERE repo = ? AND json_extract(entry, '$.merged') IS NOT 1 AND json_extract(entry, '$.phase') != 'inactive'",
        repo,
      )
    } else {
      const next = await this.github.snapshot(target, pr)
      await this.wake(TICK)
      this.replace(target, pr, next)
    }
    return new Response(null, { status: 202 })
  }

  private async accept(run: number, report: Report) {
    const entry = this.entries().find(
      (row) => row.target.repo_id === report.candidate.repo_id && row.pr === report.candidate.pr,
    )
    const active = entry?.active
    if (
      !entry?.candidate ||
      !active ||
      active.job.id !== report.candidate.id ||
      (active.run !== undefined && active.run !== run) ||
      active.attempted === undefined ||
      active.cancelled ||
      !sameCandidate(active.job, report.candidate) ||
      !sameCandidate(entry.candidate, report.candidate) ||
      (active.result !== undefined && active.result !== report.decision)
    ) {
      return new Response("Stale or unknown result", { status: 409 })
    }
    const verified = await this.github.readRun(run)
    if (
      verified.display_title !== `Merge policy ${active.job.id}` ||
      verified.head_sha !== managementSha(this.env)
    ) {
      return new Response("Run identity mismatch", { status: 409 })
    }
    await this.wake(TICK)
    this.ctx.storage.transactionSync(() => {
      this.save({
        ...entry,
        active: { ...active, run, result: report.decision, review: report.review, poll: 0 },
      })
    })
    return new Response(null, { status: 204 })
  }

  private adminState() {
    const attempt = this.mergeAttempt()
    return Response.json({
      merge_halted: this.mergeHalt(),
      merge_attempt: attempt
        ? {
            repo: attempt.target.repo,
            pr: attempt.candidate.pr,
            sha: attempt.sha,
            started: attempt.started,
            failures: attempt.failures,
          }
        : null,
      entries: this.entries().map((entry) => ({
        repo: entry.target.repo,
        pr: entry.pr,
        head: entry.head,
        phase: entry.phase,
        outcome: entry.outcome,
        run: entry.active?.run,
        merge_pending: entry.mergePending ?? false,
        failures: entry.failures ?? 0,
        retry_at: entry.retryAt,
      })),
    })
  }

  private async resume(at: number) {
    const halt = this.mergeHalt()
    if (halt?.at !== at) return new Response("The halt does not match", { status: 409 })
    await this.wake(TICK)
    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec("DELETE FROM state WHERE key = 'merge_halted'")
      this.ctx.storage.sql.exec(
        "UPDATE queue SET entry = json_set(entry, '$.dirty', json('true')) WHERE json_extract(entry, '$.phase') = 'done'",
      )
    })
    console.log(JSON.stringify({ event: "merge_resumed", halt }))
    return new Response(null, { status: 204 })
  }

  override fetch(request: Request) {
    return this.runSerial(async () => {
      switch (new URL(request.url).pathname) {
        case "/intake": {
          const { repo, pr } = intakeSchema.parse(await request.json())
          return this.intake(repo, pr)
        }
        case "/result": {
          const { run, report } = completionSchema.parse(await request.json())
          return this.accept(run, report)
        }
        case "/admin/state":
          return this.adminState()
        case "/admin/resume": {
          const { at } = resumeSchema.parse(await request.json())
          return this.resume(at)
        }
        default:
          return new Response(null, { status: 404 })
      }
    })
  }

  private promote(entries: Entry[]) {
    const running = entries.filter((entry) => entry.active)
    const served = new Map(
      this.ctx.storage.sql
        .exec<{ id: number; last_served: number }>("SELECT id, last_served FROM authors")
        .toArray()
        .map((row) => [row.id, row.last_served]),
    )
    const now = Date.now()
    const slot =
      running.length >= this.limit("RUNNING_TOTAL")
        ? undefined
        : entries
            .filter(
              (entry) =>
                entry.phase === "waiting" &&
                retryReady(entry, now) &&
                running.filter((row) => row.author === entry.author).length <
                  this.limit("RUNNING_PER_AUTHOR"),
            )
            .toSorted(
              (left, right) => (served.get(left.author) ?? 0) - (served.get(right.author) ?? 0),
            )[0]
    if (slot?.candidate) {
      const active = { job: { ...slot.candidate, id: crypto.randomUUID() }, poll: 0 }
      this.save({ ...slot, phase: "running", active, dirty: true })
      this.ctx.storage.sql.exec(
        "INSERT INTO authors (id, last_served) VALUES (?, ?) ON CONFLICT (id) DO UPDATE SET last_served = excluded.last_served",
        slot.author,
        Date.now(),
      )
      return true
    }
    const deferred = entries.find(
      (entry) =>
        entry.phase === "deferred" &&
        entries.filter((row) => row.phase === "waiting" && row.author === entry.author).length <
          this.limit("WAITING_PER_AUTHOR"),
    )
    if (deferred) {
      this.save({ ...deferred, phase: "waiting", dirty: true })
      return true
    }
    return false
  }

  // The dispatch targets a mutable ref, so the run may have started at another commit.
  // The run name carries the unique job ID, which identifies it regardless of head SHA.
  private async recoverRun(active: Active) {
    const created = encodeURIComponent(`>=${new Date(active.attempted ?? 0).toISOString()}`)
    for (let page = 1; page <= 10; page++) {
      const result = z
        .object({
          workflow_runs: z.array(z.object({ id, display_title: z.string() })),
        })
        .parse(
          await this.github.managedRun(
            `workflows/${workflow}/runs?event=workflow_dispatch&created=${created}&per_page=100&page=${page}`,
          ),
        )
      const run = result.workflow_runs.find(
        (item) => item.display_title === `Merge policy ${active.job.id}`,
      )
      if (run || result.workflow_runs.length < 100) return run?.id
    }
    return undefined
  }

  private async active(entry: Entry): Promise<void> {
    const currentActive = entry.active
    if (!currentActive) return
    const outdated = !entry.candidate || !sameCandidate(entry.candidate, currentActive.job)
    if (currentActive.attempted === undefined) {
      if (outdated) {
        this.finish(entry)
        return
      }
      let latest: Snapshot
      try {
        latest = await this.github.snapshot(entry.target, entry.pr)
      } catch (error) {
        if (isPermanentClientError(error)) {
          this.quarantine(entry, "active", error)
          return
        }
        this.backoffEntry(entry, "active", error)
        return
      }
      if (!sameSnapshot(entry, latest)) {
        this.replace(entry.target, entry.pr, latest)
        return
      }
      const currentManagementSha = managementSha(this.env)
      const currentManagementRef = managementRef(this.env)
      const attemptedActive: Active = {
        ...currentActive,
        attempted: Date.now() - 5_000,
        management: currentManagementSha,
        poll: Date.now() + POLL,
      }
      const attemptedEntry: Entry = {
        ...entry,
        active: attemptedActive,
        failures: undefined,
        retryAt: undefined,
        updatedAt: Date.now(),
      }
      this.save(attemptedEntry)
      try {
        const response = await this.github.managedRun(`workflows/${workflow}/dispatches`, "POST", {
          ref: currentManagementRef,
          inputs: { candidate: JSON.stringify(attemptedActive.job) },
        })
        const dispatchedRun = z.object({ workflow_run_id: id }).parse(response).workflow_run_id
        this.save({
          ...attemptedEntry,
          active: { ...attemptedActive, run: dispatchedRun },
          updatedAt: Date.now(),
        })
      } catch (error) {
        if (error instanceof GithubError && error.rateLimited) {
          this.save({
            ...entry,
            active: {
              ...currentActive,
              attempted: undefined,
              management: undefined,
              poll: Date.now() + rateLimitDelay(error),
            },
            updatedAt: Date.now(),
          })
          return
        }
        if (error instanceof GithubError && [400, 401, 403, 404, 422].includes(error.status)) {
          this.finish(attemptedEntry)
        } else {
          throw error
        }
      }
      return
    }
    const expiresAt = currentActive.attempted + DISPATCH_EXPIRY
    let run = currentActive.run
    if (run === undefined) {
      try {
        run = await this.recoverRun(currentActive)
      } catch (error) {
        if (Date.now() < expiresAt) throw error
      }
    }
    if (run === undefined && Date.now() >= expiresAt) {
      // The dispatch could not be confirmed before expiry.
      console.log(
        JSON.stringify({ event: "dispatch_expired", pr: entry.pr, job: currentActive.job.id }),
      )
      if (!entry.candidate || entry.synced === false) {
        this.finish(entry)
        return
      }
      const authorWaiting = this.entries().filter(
        (row) =>
          row.author === entry.author &&
          row.phase === "waiting" &&
          !(row.target.repo_id === entry.target.repo_id && row.pr === entry.pr),
      ).length
      const phase = authorWaiting >= this.limit("WAITING_PER_AUTHOR") ? "deferred" : "waiting"
      this.save({ ...entry, phase, active: undefined, dirty: true, updatedAt: Date.now() })
      return
    }
    let updatedActive: Active = {
      ...currentActive,
      run,
      poll: Date.now() + POLL,
    }
    let updatedEntry: Entry = {
      ...entry,
      active: updatedActive,
      updatedAt: Date.now(),
    }
    this.save(updatedEntry)
    if (run === undefined) return
    const currentManagementSha = managementSha(this.env)
    const info = await this.github.readRun(run)
    if (info.status !== "completed") {
      if ((outdated || info.head_sha !== currentManagementSha) && !updatedActive.cancelled) {
        try {
          await this.github.managedRun(`runs/${run}/cancel`, "POST")
          updatedActive = { ...updatedActive, cancelled: true }
          updatedEntry = { ...updatedEntry, active: updatedActive, updatedAt: Date.now() }
          this.save(updatedEntry)
        } catch (error) {
          if (!(error instanceof GithubError) || error.status !== 409) throw error
        }
      }
      return
    }
    let latest: Snapshot
    try {
      latest = await this.github.snapshot(entry.target, entry.pr)
    } catch (error) {
      if (isPermanentClientError(error)) {
        this.quarantine(updatedEntry, "active", error)
        return
      }
      throw error
    }
    if (!sameSnapshot(entry, latest)) this.replace(entry.target, entry.pr, latest)
    const current = this.entries().find(
      (row) => row.target.repo_id === entry.target.repo_id && row.pr === entry.pr,
    )
    if (!current) throw new Error("Missing queue entry")
    if (
      current.candidate &&
      sameCandidate(current.candidate, updatedActive.job) &&
      info.head_sha !== currentManagementSha &&
      updatedActive.management !== currentManagementSha
    ) {
      this.save({
        ...current,
        phase: "running",
        dirty: true,
        updatedAt: Date.now(),
        active: { job: { ...current.candidate, id: crypto.randomUUID() }, poll: 0 },
      })
      return
    }
    const verified =
      current.candidate &&
      sameCandidate(current.candidate, updatedActive.job) &&
      !updatedActive.cancelled &&
      info.conclusion === "success" &&
      info.head_sha === currentManagementSha
    this.finish(
      current,
      verified ? updatedActive.result : undefined,
      info.head_sha !== currentManagementSha,
    )
  }

  private finish(entry: Entry, outcome?: Decision, managementShaMismatch?: boolean) {
    if (entry.candidate && entry.synced === false) {
      this.save({
        ...entry,
        phase: entry.empty ? "empty" : "waiting_for_sync",
        active: undefined,
        outcome: undefined,
        outcomeManagement: undefined,
        managementShaMismatch: undefined,
        verifiedCheckId: undefined,
        staleVerified: appendCheckRef(
          entry.staleVerified,
          entry.verifiedCheckId ? { head: entry.head, checkId: entry.verifiedCheckId } : undefined,
        ),
        mergePending: false,
        dirty: true,
        updatedAt: Date.now(),
      })
      return
    }
    const changed =
      entry.candidate && entry.active && !sameCandidate(entry.candidate, entry.active.job)
    if (entry.candidate && changed) {
      this.save({
        ...entry,
        phase: "running",
        dirty: true,
        updatedAt: Date.now(),
        active: { job: { ...entry.candidate, id: crypto.randomUUID() }, poll: 0 },
      })
      return
    }
    this.save({
      ...entry,
      phase: entry.candidate ? "done" : "inactive",
      active: undefined,
      outcome,
      outcomeManagement: entry.candidate ? managementSha(this.env) : undefined,
      review: outcome ? entry.active?.review : undefined,
      managementShaMismatch,
      dirty: entry.dirty || entry.candidate !== null,
      updatedAt: Date.now(),
    })
  }

  private async resolveAttempt(attempt: Attempt) {
    const target = this.github.mergeTarget(attempt.target)
    const detail = { repo: attempt.target.repo, pr: attempt.candidate.pr }
    if (!target) {
      this.haltMerges({ ...detail, reason: "The merge target changed during a merge attempt." })
      this.clearAttempt(attempt)
      return TICK
    }
    let current = attempt
    try {
      let sha = attempt.sha
      if (!sha) {
        const state = await this.github.mergeState(target, attempt.candidate.pr)
        if (!state.merged) {
          if (state.open && Date.now() - attempt.started < ATTEMPT_SETTLE) return ATTEMPT_RETRY
          this.clearAttempt(attempt)
          this.markDirty(attempt)
          return TICK
        }
        sha = state.sha
        current = { ...attempt, sha }
        this.saveAttempt(current)
      }
      await this.github.verifyMergedCommit(target, attempt.candidate, sha)
      console.log(JSON.stringify({ event: "merge_verified", ...detail, sha }))
      const configuredPublishRepo = publishRepoId(this.env)
      if (!this.isMergeHalted() && configuredPublishRepo === attempt.target.repo_id) {
        try {
          await this.github.dispatchPublish(target, attempt.candidate, sha)
          console.log(JSON.stringify({ event: "publish_dispatched", ...detail, sha }))
        } catch (error) {
          console.log(
            JSON.stringify({
              event: "publish_dispatch_failed",
              ...detail,
              sha,
              error: String(error),
            }),
          )
        }
      }
      this.clearAttempt(attempt)
      this.markDirty(attempt)
      return TICK
    } catch (error) {
      if (error instanceof MergeMismatchError || error instanceof UnverifiedMergeError) {
        this.haltMerges({
          ...detail,
          sha: error instanceof MergeMismatchError ? error.sha : current.sha,
          reason: error.message,
        })
        this.clearAttempt(attempt)
        return TICK
      }
      const failures = current.failures + 1
      if (failures >= ATTEMPT_FAILURES) {
        this.haltMerges({
          ...detail,
          sha: current.sha,
          reason: `The merge result could not be read after ${failures} attempts: ${String(error)}`,
        })
        this.clearAttempt(attempt)
        return TICK
      }
      console.log(
        JSON.stringify({ event: "merge_unresolved", ...detail, failures, error: String(error) }),
      )
      this.saveAttempt({ ...current, failures })
      return ATTEMPT_RETRY
    }
  }

  private markDirty(attempt: Attempt) {
    this.ctx.storage.sql.exec(
      "UPDATE queue SET entry = json_set(entry, '$.dirty', json('true'), '$.mergePending', json('false')) WHERE repo = ? AND pr = ?",
      attempt.target.repo_id,
      attempt.candidate.pr,
    )
  }

  private async tick() {
    const attempt = this.mergeAttempt()
    if (attempt) return this.resolveAttempt(attempt)
    const now = Date.now()
    let entries = this.entries()
    if (this.garbageCollect(entries, now)) {
      entries = this.entries()
    }

    const refreshRows = this.ctx.storage.sql
      .exec<{ repo: number; pr: number }>(
        "SELECT repo, pr FROM queue WHERE refresh = 1 ORDER BY repo, pr",
      )
      .toArray()
    for (const refreshRow of refreshRows) {
      const entry = entries.find(
        (row) => row.target.repo_id === refreshRow.repo && row.pr === refreshRow.pr,
      )
      if (!entry) {
        this.ctx.storage.sql.exec(
          "UPDATE queue SET refresh = 0 WHERE repo = ? AND pr = ?",
          refreshRow.repo,
          refreshRow.pr,
        )
        return TICK
      }
      if (!retryReady(entry, now)) continue
      try {
        const snapshot = await this.github.snapshot(entry.target, entry.pr)
        if (sameSnapshot(entry, snapshot)) {
          // A past retryAt would keep waking the alarm.
          if (entry.retryAt !== undefined) {
            this.save({ ...entry, failures: undefined, retryAt: undefined, updatedAt: Date.now() })
          }
        } else {
          this.replace(entry.target, entry.pr, snapshot)
        }
        this.ctx.storage.sql.exec(
          "UPDATE queue SET refresh = 0 WHERE repo = ? AND pr = ?",
          refreshRow.repo,
          refreshRow.pr,
        )
        return TICK
      } catch (error) {
        if (isPermanentClientError(error)) {
          this.quarantine(entry, "refresh", error)
          return TICK
        }
        return this.backoffEntry(entry, "refresh", error)
      }
    }

    const old = entries.find((entry) => Boolean(entry.superseded?.length) && retryReady(entry, now))
    const firstSuperseded = old?.superseded?.[0]
    if (old && firstSuperseded) {
      try {
        await this.github.check(
          old.target,
          old.pr,
          firstSuperseded.head,
          { status: "completed", summary: "A newer candidate replaced this result." },
          firstSuperseded.checkId,
        )
        this.save({
          ...old,
          superseded: dropFirstCheckRef(old.superseded),
          failures: undefined,
          retryAt: undefined,
          updatedAt: Date.now(),
        })
        return TICK
      } catch (error) {
        if (isPermanentClientError(error)) {
          console.log(
            JSON.stringify({
              event: "superseded_check_dropped",
              repo: old.target.repo,
              pr: old.pr,
              head: firstSuperseded.head,
              error: String(error),
            }),
          )
          this.save({
            ...old,
            superseded: dropFirstCheckRef(old.superseded),
            failures: undefined,
            retryAt: undefined,
            updatedAt: Date.now(),
          })
          return TICK
        }
        return this.backoffEntry(old, "superseded", error)
      }
    }

    const stale = entries.find(
      (entry) => Boolean(entry.staleVerified?.length) && retryReady(entry, now),
    )
    const firstStale = stale?.staleVerified?.[0]
    if (stale && firstStale) {
      try {
        await this.github.check(
          stale.target,
          stale.pr,
          firstStale.head,
          this.isMergeHalted()
            ? haltedNotice
            : { status: "completed", summary: staleVerifiedSummary },
          firstStale.checkId,
          verifiedMergeTreeCheck,
        )
        this.save({
          ...stale,
          staleVerified: dropFirstCheckRef(stale.staleVerified),
          failures: undefined,
          retryAt: undefined,
          updatedAt: Date.now(),
        })
        return TICK
      } catch (error) {
        if (isPermanentClientError(error)) {
          console.log(
            JSON.stringify({
              event: "stale_verified_check_dropped",
              repo: stale.target.repo,
              pr: stale.pr,
              head: firstStale.head,
              error: String(error),
            }),
          )
          this.save({
            ...stale,
            staleVerified: dropFirstCheckRef(stale.staleVerified),
            failures: undefined,
            retryAt: undefined,
            updatedAt: Date.now(),
          })
          return TICK
        }
        return this.backoffEntry(stale, "staleVerified", error)
      }
    }

    const currentManagementSha = managementSha(this.env)
    const outdated = entries.find(
      (entry) =>
        entry.phase === "done" &&
        entry.candidate &&
        entry.outcomeManagement !== currentManagementSha,
    )
    if (outdated) {
      this.save({
        ...outdated,
        phase: "waiting",
        outcome: undefined,
        outcomeManagement: undefined,
        review: undefined,
        managementShaMismatch: undefined,
        verifiedCheckId: undefined,
        staleVerified: appendCheckRef(
          outdated.staleVerified,
          outdated.verifiedCheckId
            ? { head: outdated.head, checkId: outdated.verifiedCheckId }
            : undefined,
        ),
        mergePending: false,
        dirty: true,
        updatedAt: Date.now(),
      })
      return TICK
    }

    const notice = entries.find((entry) => entry.dirty && retryReady(entry, now))
    if (notice) {
      if (notice.merged && notice.phase === "inactive") {
        // A merged pull request keeps the decision its merge was based on.
        this.save({
          ...notice,
          dirty: false,
          mergePending: false,
          approvalPoll: undefined,
          failures: undefined,
          retryAt: undefined,
          updatedAt: Date.now(),
        })
        return TICK
      }
      try {
        const target = this.github.mergeTarget(notice.target)
        const candidate = notice.candidate
        const eligible =
          notice.phase === "done" &&
          candidate &&
          notice.outcomeManagement === currentManagementSha &&
          (notice.outcome === "auto_merge" || (target && notice.outcome === "requires_approval"))
        let mergeBranchMatches = false
        let latest: Snapshot | undefined
        if (eligible) {
          latest = await this.github.snapshot(notice.target, notice.pr)
          mergeBranchMatches = latest.branch === target?.branch
          if (!sameSnapshot(notice, latest)) {
            this.replace(notice.target, notice.pr, latest)
            return TICK
          }
        }
        const needsApproval =
          target && eligible && mergeBranchMatches && notice.outcome === "requires_approval"
        const approved = Boolean(
          needsApproval &&
          candidate &&
          (await this.github.approved(target, candidate, notice.author)),
        )
        const halted = this.isMergeHalted()
        const checkId = await this.github.check(
          notice.target,
          notice.pr,
          notice.head,
          halted && notice.phase === "done" ? haltedNotice : checkNotice(notice, approved),
          notice.checkId,
        )
        const readyToMerge = Boolean(
          target && eligible && mergeBranchMatches && (!needsApproval || approved) && !halted,
        )
        const verifiedCheckId =
          readyToMerge && candidate
            ? await this.github.verifyMergeTree(
                notice.target,
                candidate,
                latest?.mergeCommit ?? null,
              )
            : null
        if (verifiedCheckId === null && notice.verifiedCheckId) {
          await this.github.check(
            notice.target,
            notice.pr,
            notice.head,
            halted ? haltedNotice : { status: "completed", summary: staleVerifiedSummary },
            notice.verifiedCheckId,
            verifiedMergeTreeCheck,
          )
        }
        console.log(
          JSON.stringify({
            event: "notice",
            repo: notice.target.repo,
            pr: notice.pr,
            head: notice.head,
            phase: notice.phase,
            outcome: notice.outcome,
            eligible: Boolean(eligible),
            mergeTarget: Boolean(target),
            mergeBranchMatches,
            mergeCommit: latest?.mergeCommit ?? null,
            approved,
            halted,
            readyToMerge,
            verifiedCheckId,
          }),
        )
        this.save({
          ...notice,
          checkId,
          verifiedCheckId: verifiedCheckId ?? undefined,
          dirty: false,
          failures: undefined,
          retryAt: undefined,
          updatedAt: Date.now(),
          mergePending: readyToMerge && verifiedCheckId !== null,
          approvalPoll:
            (needsApproval && !approved) || (readyToMerge && verifiedCheckId === null)
              ? Date.now() + APPROVAL_POLL
              : undefined,
        })
        return TICK
      } catch (error) {
        if (isPermanentClientError(error)) {
          this.quarantine(notice, "notice", error)
          return TICK
        }
        return this.backoffEntry(notice, "notice", error)
      }
    }

    const sync = entries.find(
      (entry) =>
        entry.phase === "waiting_for_sync" &&
        entry.candidate &&
        entry.sameRepo &&
        entry.syncAttempted !== entry.candidate.base_sha &&
        retryReady(entry, now),
    )
    if (sync?.candidate) {
      const target = this.github.mergeTarget(sync.target)
      if (target) {
        try {
          await this.github.updateBranch(target, sync.pr, sync.head)
        } catch (error) {
          // expected_head_sha makes it safe to repeat an update whose outcome is unknown.
          if (!isPermanentClientError(error)) return this.backoffEntry(sync, "sync", error)
          console.log(
            JSON.stringify({
              event: "branch_update_failed",
              repo: sync.target.repo,
              pr: sync.pr,
              error: String(error),
            }),
          )
        }
      }
      this.save({
        ...sync,
        syncAttempted: sync.candidate.base_sha,
        failures: undefined,
        retryAt: undefined,
        updatedAt: Date.now(),
      })
      return TICK
    }

    const pending = this.isMergeHalted()
      ? undefined
      : entries.find((entry) => entry.mergePending && retryReady(entry, now))
    if (pending?.candidate && pending.checkId && pending.verifiedCheckId) {
      const target = this.github.mergeTarget(pending.target)
      const settled: Entry = {
        ...pending,
        mergePending: false,
        failures: undefined,
        retryAt: undefined,
        updatedAt: Date.now(),
      }
      if (target) {
        let ready: boolean
        try {
          if (
            pending.outcome === "requires_approval" &&
            !(await this.github.approved(target, pending.candidate, pending.author))
          ) {
            this.save({ ...settled, dirty: true })
            return TICK
          }
          ready = await this.github.readyToMerge(
            pending.target,
            target,
            pending.candidate,
            pending.checkId,
            pending.verifiedCheckId,
          )
        } catch (error) {
          if (isPermanentClientError(error)) {
            this.quarantine(pending, "merge", error)
            return TICK
          }
          return this.backoffEntry(pending, "merge", error)
        }
        let merged = false
        if (ready) {
          const record = {
            target: pending.target,
            candidate: pending.candidate,
            started: Date.now(),
            failures: 0,
          }
          this.saveAttempt(record)
          await this.ctx.storage.sync()
          try {
            const sha = await this.github.mergeCandidate(target, pending.candidate)
            this.saveAttempt({ ...record, sha })
            merged = true
          } catch (error) {
            if (error instanceof GithubError && [405, 409, 422].includes(error.status)) {
              this.clearAttempt(record)
            } else {
              console.log(
                JSON.stringify({
                  event: "merge_unconfirmed",
                  repo: pending.target.repo,
                  pr: pending.pr,
                  error: String(error),
                }),
              )
              this.save(settled)
              return TICK
            }
          }
        }
        console.log(
          JSON.stringify({ event: "merge", repo: pending.target.repo, pr: pending.pr, merged }),
        )
        if (!merged) {
          this.save({ ...settled, approvalPoll: Date.now() + APPROVAL_POLL })
          return TICK
        }
      }
      this.save(settled)
      return TICK
    }

    const approval = entries.find((entry) => entry.approvalPoll && entry.approvalPoll <= now)
    if (approval) {
      this.save({ ...approval, dirty: true, approvalPoll: undefined, updatedAt: Date.now() })
      return TICK
    }

    const ready = entries.find(
      (entry) => entry.active && entry.active.poll <= now && retryReady(entry, now),
    )
    if (ready?.active) {
      await this.active(ready)
      return TICK
    }

    if (this.ctx.storage.transactionSync(() => this.promote(entries))) return TICK
    const polls = entries.flatMap((entry) =>
      [entry.active?.poll, entry.approvalPoll, entry.retryAt].filter((time) => time !== undefined),
    )
    return polls.length ? Math.min(...polls) - Date.now() : null
  }

  override alarm() {
    return this.runSerial(async () => {
      await this.ctx.storage.setAlarm(Date.now() + POLL)
      try {
        const delay = await this.tick()
        if (delay === null) await this.ctx.storage.deleteAlarm()
        else await this.wake(delay)
      } catch (error) {
        console.log(JSON.stringify({ event: "tick_failed", error: String(error) }))
        throw error
      }
    })
  }
}
