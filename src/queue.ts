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
  phase: z.enum(["waiting", "deferred", "running", "done", "inactive", "waiting_for_sync"]),
  queued: z.number(),
  active: activeSchema.optional(),
  dirty: z.boolean(),
  synced: z.boolean().optional(),
  sameRepo: z.boolean().optional(),
  syncAttempted: oid.optional(),
  checkId: id.optional(),
  verifiedCheckId: id.optional(),
  superseded: z.object({ head: oid, checkId: id }).optional(),
  staleVerified: z.object({ head: oid, checkId: id }).optional(),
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
type Attempt = z.infer<typeof attemptSchema>
type Active = z.infer<typeof activeSchema>
type Entry = z.infer<typeof entrySchema>
type Snapshot = Awaited<ReturnType<GitHub["snapshot"]>>
const intakeSchema = z.object({ repo: id, pr: id.optional() })
const completionSchema = z.object({ run: id, report: reportSchema })
const TICK = 1_000
const POLL = 60_000
const APPROVAL_POLL = 5 * POLL
const ATTEMPT_RETRY = 10 * TICK
const ATTEMPT_SETTLE = 2 * POLL
const ATTEMPT_FAILURES = 5
const DISPATCH_EXPIRY = 15 * POLL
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
    (entry.candidate && next.candidate
      ? sameCandidate(entry.candidate, next.candidate)
      : entry.candidate === next.candidate)
  )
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

  private isMergeHalted() {
    return (
      this.ctx.storage.sql
        .exec<{ value: string }>("SELECT value FROM state WHERE key = 'merge_halted'")
        .toArray().length > 0
    )
  }

  private haltMerges(detail: { repo: string; pr: number; sha?: string; reason: string }) {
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
    this.ctx.storage.sql.exec(
      "INSERT INTO queue (repo, pr, entry) VALUES (?, ?, ?) ON CONFLICT (repo, pr) DO UPDATE SET entry = excluded.entry",
      entry.target.repo_id,
      entry.pr,
      JSON.stringify(entry),
    )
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
      const superseded =
        changedHead &&
        prior?.checkId &&
        (prior.phase === "waiting" ||
          prior.phase === "running" ||
          prior.outcome === "auto_merge" ||
          prior.outcome === "requires_approval")
          ? { head: prior.head, checkId: prior.checkId }
          : prior?.superseded
      const staleVerified =
        prior?.verifiedCheckId && (!next.merged || this.isMergeHalted())
          ? { head: prior.head, checkId: prior.verifiedCheckId }
          : prior?.staleVerified
      const phase = prior?.active
        ? "running"
        : !next.candidate
          ? "inactive"
          : !next.synced
            ? "waiting_for_sync"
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
        sameRepo: next.sameRepo,
        queued: prior?.queued ?? Date.now(),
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
      this.ctx.storage.sql.exec("UPDATE queue SET refresh = 1 WHERE repo = ?", repo)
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
    const slot =
      running.length >= this.limit("RUNNING_TOTAL")
        ? undefined
        : entries
            .filter(
              (entry) =>
                entry.phase === "waiting" &&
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

  private async active(entry: Entry, active: Active) {
    const outdated = !entry.candidate || !sameCandidate(entry.candidate, active.job)
    if (active.attempted === undefined) {
      if (outdated) return this.finish(entry)
      const latest = await this.github.snapshot(entry.target, entry.pr)
      if (!sameSnapshot(entry, latest)) return this.replace(entry.target, entry.pr, latest)
      const currentManagementSha = managementSha(this.env)
      const currentManagementRef = managementRef(this.env)
      active.attempted = Date.now() - 5_000
      active.management = currentManagementSha
      active.poll = Date.now() + POLL
      this.save(entry)
      try {
        const response = await this.github.managedRun(`workflows/${workflow}/dispatches`, "POST", {
          ref: currentManagementRef,
          inputs: { candidate: JSON.stringify(active.job) },
        })
        active.run = z.object({ workflow_run_id: id }).parse(response).workflow_run_id
        this.save(entry)
      } catch (error) {
        if (error instanceof GithubError && [400, 401, 403, 404, 422].includes(error.status)) {
          this.finish(entry)
        } else {
          throw error
        }
      }
      return
    }
    const expiresAt = active.attempted + DISPATCH_EXPIRY
    let run = active.run
    if (run === undefined) {
      try {
        run = await this.recoverRun(active)
      } catch (error) {
        if (Date.now() < expiresAt) throw error
      }
    }
    if (run === undefined && Date.now() >= expiresAt) {
      // The dispatch could not be confirmed before expiry.
      console.log(JSON.stringify({ event: "dispatch_expired", pr: entry.pr, job: active.job.id }))
      if (!entry.candidate || entry.synced === false) return this.finish(entry)
      const authorWaiting = this.entries().filter(
        (row) =>
          row.author === entry.author &&
          row.phase === "waiting" &&
          !(row.target.repo_id === entry.target.repo_id && row.pr === entry.pr),
      ).length
      const phase = authorWaiting >= this.limit("WAITING_PER_AUTHOR") ? "deferred" : "waiting"
      this.save({ ...entry, phase, active: undefined, dirty: true })
      return
    }
    active.run = run
    active.poll = Date.now() + POLL
    this.save(entry)
    if (run === undefined) return
    const currentManagementSha = managementSha(this.env)
    const info = await this.github.readRun(run)
    if (info.status !== "completed") {
      if ((outdated || info.head_sha !== currentManagementSha) && !active.cancelled) {
        try {
          await this.github.managedRun(`runs/${run}/cancel`, "POST")
          active.cancelled = true
          this.save(entry)
        } catch (error) {
          if (!(error instanceof GithubError) || error.status !== 409) throw error
        }
      }
      return
    }
    const latest = await this.github.snapshot(entry.target, entry.pr)
    if (!sameSnapshot(entry, latest)) this.replace(entry.target, entry.pr, latest)
    const current = this.entries().find(
      (row) => row.target.repo_id === entry.target.repo_id && row.pr === entry.pr,
    )
    if (!current) throw new Error("Missing queue entry")
    if (
      current.candidate &&
      sameCandidate(current.candidate, active.job) &&
      info.head_sha !== currentManagementSha &&
      active.management !== currentManagementSha
    ) {
      this.save({
        ...current,
        phase: "running",
        dirty: true,
        active: { job: { ...current.candidate, id: crypto.randomUUID() }, poll: 0 },
      })
      return
    }
    const verified =
      current.candidate &&
      sameCandidate(current.candidate, active.job) &&
      !active.cancelled &&
      info.conclusion === "success" &&
      info.head_sha === currentManagementSha
    this.finish(
      current,
      verified ? active.result : undefined,
      info.head_sha !== currentManagementSha,
    )
  }

  private finish(entry: Entry, outcome?: Decision, managementShaMismatch?: boolean) {
    if (entry.candidate && entry.synced === false) {
      this.save({
        ...entry,
        phase: "waiting_for_sync",
        active: undefined,
        outcome: undefined,
        outcomeManagement: undefined,
        managementShaMismatch: undefined,
        verifiedCheckId: undefined,
        staleVerified: entry.verifiedCheckId
          ? { head: entry.head, checkId: entry.verifiedCheckId }
          : entry.staleVerified,
        mergePending: false,
        dirty: true,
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
          await this.github.dispatchPublish(attempt.target, attempt.candidate, sha)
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
    const refresh = this.ctx.storage.sql
      .exec<{ repo: number; pr: number }>(
        "SELECT repo, pr FROM queue WHERE refresh = 1 ORDER BY repo, pr LIMIT 1",
      )
      .toArray()[0]
    const entries = this.entries()
    if (refresh) {
      const entry = entries.find(
        (row) => row.target.repo_id === refresh.repo && row.pr === refresh.pr,
      )
      if (!entry) throw new Error("Missing refresh entry")
      this.replace(entry.target, entry.pr, await this.github.snapshot(entry.target, entry.pr))
      this.ctx.storage.sql.exec(
        "UPDATE queue SET refresh = 0 WHERE repo = ? AND pr = ?",
        refresh.repo,
        refresh.pr,
      )
      return TICK
    }
    const old = entries.find((entry) => entry.superseded)
    if (old?.superseded) {
      await this.github.check(
        old.target,
        old.pr,
        old.superseded.head,
        { status: "completed", summary: "A newer candidate replaced this result." },
        old.superseded.checkId,
      )
      this.save({ ...old, superseded: undefined })
      return TICK
    }
    const stale = entries.find((entry) => entry.staleVerified)
    if (stale?.staleVerified) {
      await this.github.check(
        stale.target,
        stale.pr,
        stale.staleVerified.head,
        this.isMergeHalted()
          ? haltedNotice
          : { status: "completed", summary: staleVerifiedSummary },
        stale.staleVerified.checkId,
        verifiedMergeTreeCheck,
      )
      this.save({ ...stale, staleVerified: undefined })
      return TICK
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
        staleVerified: outdated.verifiedCheckId
          ? { head: outdated.head, checkId: outdated.verifiedCheckId }
          : outdated.staleVerified,
        mergePending: false,
        dirty: true,
      })
      return TICK
    }
    const notice = entries.find((entry) => entry.dirty)
    if (notice) {
      if (notice.merged && notice.phase === "inactive") {
        // A merged pull request keeps the decision its merge was based on.
        this.save({ ...notice, dirty: false, mergePending: false, approvalPoll: undefined })
        return TICK
      }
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
          ? await this.github.verifyMergeTree(notice.target, candidate, latest?.mergeCommit ?? null)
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
        mergePending: readyToMerge && verifiedCheckId !== null,
        approvalPoll:
          (needsApproval && !approved) || (readyToMerge && verifiedCheckId === null)
            ? Date.now() + APPROVAL_POLL
            : undefined,
      })
      return TICK
    }
    const sync = entries.find(
      (entry) =>
        entry.phase === "waiting_for_sync" &&
        entry.candidate &&
        entry.sameRepo &&
        entry.syncAttempted !== entry.candidate.base_sha,
    )
    if (sync?.candidate) {
      const target = this.github.mergeTarget(sync.target)
      this.save({ ...sync, syncAttempted: sync.candidate.base_sha })
      if (target) {
        await this.github.updateBranch(target, sync.pr, sync.head)
      }
      return TICK
    }
    const pending = this.isMergeHalted() ? undefined : entries.find((entry) => entry.mergePending)
    if (pending?.candidate && pending.checkId && pending.verifiedCheckId) {
      const target = this.github.mergeTarget(pending.target)
      if (target) {
        if (
          pending.outcome === "requires_approval" &&
          !(await this.github.approved(target, pending.candidate, pending.author))
        ) {
          this.save({ ...pending, dirty: true, mergePending: false })
          return TICK
        }
        const ready = await this.github.readyToMerge(
          pending.target,
          target,
          pending.candidate,
          pending.checkId,
          pending.verifiedCheckId,
        )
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
              this.save({ ...pending, mergePending: false })
              return TICK
            }
          }
        }
        console.log(
          JSON.stringify({ event: "merge", repo: pending.target.repo, pr: pending.pr, merged }),
        )
        if (!merged) {
          this.save({
            ...pending,
            mergePending: false,
            approvalPoll: Date.now() + APPROVAL_POLL,
          })
          return TICK
        }
      }
      this.save({ ...pending, mergePending: false })
      return TICK
    }
    const approval = entries.find((entry) => entry.approvalPoll && entry.approvalPoll <= Date.now())
    if (approval) {
      this.save({ ...approval, dirty: true, approvalPoll: undefined })
      return TICK
    }
    const ready = entries.find((entry) => entry.active && entry.active.poll <= Date.now())
    if (ready?.active) {
      await this.active(ready, ready.active)
      return TICK
    }
    if (this.ctx.storage.transactionSync(() => this.promote(entries))) return TICK
    const polls = entries.flatMap((entry) =>
      [entry.active?.poll, entry.approvalPoll].filter((time) => time !== undefined),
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
