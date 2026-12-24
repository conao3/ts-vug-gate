import { env } from "cloudflare:workers"
import { http, HttpResponse } from "msw"
import * as z from "zod"
import { dispatchSchema } from "../src/protocol.ts"
import type { Decision, Dispatch } from "../src/protocol.ts"

const api = "https://api.github.com"
const root = `${api}/repos/example/strict-packages`
const actions = `${api}/repos/example/gate/actions`
const repoId = 100

type Pull = {
  author: number
  head: string
  // The base commit that the head contains.
  containedBase: string
  open: boolean
  empty: boolean
  merged: boolean
}
type Run = { job: Dispatch; status: "in_progress" | "completed"; conclusion: string | null }
type Check = {
  id: number
  app: { id: number }
  name: string
  head_sha: string
  external_id: string
  status: string
  conclusion: string | null
  output: { summary: string }
}

const checkBody = z.object({
  name: z.string(),
  head_sha: z.string().optional(),
  external_id: z.string(),
  status: z.string(),
  conclusion: z.string().optional(),
  output: z.object({ summary: z.string() }),
})

/** GitHub with one strictly protected repository and the managed workflow. */
export class FakeGitHub {
  base = ""
  readonly pulls = new Map<number, Pull>()
  readonly runs: Run[] = []
  readonly checks: Check[] = []
  readonly merges: { pr: number; base: string; head: string }[] = []
  readonly branchUpdates: { pr: number; empty: boolean }[] = []
  tamperNextMerge = false
  private commits = 0
  private readonly squashed = new Map<string, { tree: string; parent: string }>()

  constructor() {
    this.base = this.commit()
  }

  commit() {
    return (++this.commits).toString(16).padStart(40, "0")
  }

  open(pr: number, author: number, changes: Partial<Pull> = {}) {
    const pull = {
      author,
      head: this.commit(),
      containedBase: this.base,
      open: true,
      empty: false,
      merged: false,
      ...changes,
    }
    this.pulls.set(pr, pull)
    return pull
  }

  pull(pr: number) {
    const found = this.pulls.get(pr)
    if (!found) throw new Error(`Missing pull request ${pr}`)
    return found
  }

  latestCheck(name: string, head: string) {
    return this.checks.findLast((entry) => entry.name === name && entry.head_sha === head)
  }

  report(run: number, decision: Decision) {
    const job = this.runs[run - 1]?.job
    if (!job) throw new Error(`Missing run ${run}`)
    return { run, report: { candidate: job, decision } }
  }

  // The tree and test merge commit of a head are derived from its SHA.
  tree = (head: string) => `b${head.slice(1)}`
  testMerge = (head: string) => `c${head.slice(1)}`

  commitObject(sha: string) {
    const squashed = this.squashed.get(sha)
    if (squashed) return { sha, tree: { sha: squashed.tree }, parents: [{ sha: squashed.parent }] }
    if (sha.startsWith("c")) {
      const head = `0${sha.slice(1)}`
      return { sha, tree: { sha: this.tree(head) }, parents: [{ sha: this.base }, { sha: head }] }
    }
    return { sha, tree: { sha: this.tree(sha) }, parents: [] }
  }

  merge(pr: number, head: string) {
    const pull = this.pull(pr)
    const required = this.latestCheck("vug/verified-merge-tree", head)
    if (!pull.open || pull.empty || head !== pull.head) return null
    if (pull.containedBase !== this.base || required?.conclusion !== "success") return null
    const sha = this.commit()
    this.merges.push({ pr, base: this.base, head })
    this.squashed.set(sha, {
      tree: this.tamperNextMerge ? "d".repeat(40) : this.tree(head),
      parent: this.base,
    })
    this.tamperNextMerge = false
    this.base = sha
    pull.open = false
    pull.merged = true
    return sha
  }
}

const missing = () => new HttpResponse(null, { status: 404 })

/** Handlers that answer from the world returned by `current`. */
export function handlers(current: () => FakeGitHub) {
  return [
    http.post(`${api}/app/installations/:id/access_tokens`, () =>
      HttpResponse.json(
        { token: "installation", expires_at: new Date(Date.now() + 3_600_000).toISOString() },
        { status: 201 },
      ),
    ),
    http.get(root, () =>
      HttpResponse.json({
        id: repoId,
        full_name: "example/strict-packages",
        default_branch: "master",
      }),
    ),
    http.get(`${root}/git/ref/heads/master`, () =>
      HttpResponse.json({ object: { sha: current().base } }),
    ),
    http.get(`${root}/pulls/:pr`, ({ params }) => {
      const pull = current().pull(Number(params.pr))
      return HttpResponse.json({
        number: Number(params.pr),
        state: pull.open ? "open" : "closed",
        draft: false,
        merged: pull.merged,
        user: { id: pull.author },
        base: { ref: "master", repo: { id: repoId } },
        head: { sha: pull.head, repo: { id: repoId } },
      })
    }),
    http.get(`${root}/git/ref/pull/:pr/merge`, ({ params }) =>
      HttpResponse.json({
        object: { sha: current().testMerge(current().pull(Number(params.pr)).head) },
      }),
    ),
    http.get(`${root}/git/commits/:sha`, ({ params }) =>
      HttpResponse.json(current().commitObject(String(params.sha))),
    ),
    http.get(`${root}/compare/:range`, ({ params }) => {
      const [base, head] = String(params.range).split("...")
      const pull = [...current().pulls.values()].find((item) => item.head === head)
      if (!pull) return missing()
      return HttpResponse.json({
        status: pull.empty ? "identical" : pull.containedBase === base ? "ahead" : "diverged",
      })
    }),
    http.get(`${root}/commits/:head/check-runs`, ({ params, request }) => {
      const name = new URL(request.url).searchParams.get("check_name")
      return HttpResponse.json({
        check_runs: current().checks.filter(
          (entry) => entry.head_sha === params.head && entry.name === name,
        ),
      })
    }),
    http.get(`${root}/check-runs/:id`, ({ params }) => {
      const found = current().checks[Number(params.id) - 1]
      return found ? HttpResponse.json(found) : missing()
    }),
    http.post(`${root}/check-runs`, async ({ request }) => {
      const body = checkBody.parse(await request.json())
      const { checks } = current()
      const created = {
        ...body,
        id: checks.length + 1,
        app: { id: Number(env.GITHUB_APP_ID) },
        head_sha: z.string().parse(body.head_sha),
        conclusion: body.conclusion ?? null,
      }
      checks.push(created)
      return HttpResponse.json(created, { status: 201 })
    }),
    http.patch(`${root}/check-runs/:id`, async ({ params, request }) => {
      const found = current().checks[Number(params.id) - 1]
      if (!found) return missing()
      const { status, conclusion, output } = checkBody.parse(await request.json())
      Object.assign(found, { status, conclusion: conclusion ?? null, output })
      return HttpResponse.json(found)
    }),
    http.put(`${root}/pulls/:pr/update-branch`, ({ params }) => {
      const pr = Number(params.pr)
      const world = current()
      const pull = world.pull(pr)
      world.branchUpdates.push({ pr, empty: pull.empty })
      pull.head = world.commit()
      pull.containedBase = world.base
      return new HttpResponse(null, { status: 202 })
    }),
    http.put(`${root}/pulls/:pr/merge`, async ({ params, request }) => {
      const { sha: head } = z.object({ sha: z.string() }).parse(await request.json())
      const sha = current().merge(Number(params.pr), head)
      return sha
        ? HttpResponse.json({ merged: true, sha })
        : HttpResponse.json({ message: "refused" }, { status: 405 })
    }),
    http.post(`${actions}/workflows/merge-policy.yml/dispatches`, async ({ request }) => {
      const { inputs } = z
        .object({ inputs: z.object({ candidate: z.string() }) })
        .parse(await request.json())
      const { runs } = current()
      runs.push({
        job: dispatchSchema.parse(JSON.parse(inputs.candidate)),
        status: "in_progress",
        conclusion: null,
      })
      return HttpResponse.json({ workflow_run_id: runs.length })
    }),
    http.get(`${actions}/runs/:id`, ({ params }) => {
      const run = current().runs[Number(params.id) - 1]
      if (!run) return missing()
      return HttpResponse.json({
        id: Number(params.id),
        display_title: `Merge policy ${run.job.id}`,
        status: run.status,
        conclusion: run.conclusion,
        head_sha: env.MANAGEMENT_SHA,
        html_url: "https://example.test/run",
      })
    }),
    http.post(`${actions}/runs/:id/cancel`, ({ params }) => {
      const run = current().runs[Number(params.id) - 1]
      if (!run) return missing()
      if (run.status === "completed") return new HttpResponse(null, { status: 409 })
      Object.assign(run, { status: "completed", conclusion: "cancelled" })
      return new HttpResponse(null, { status: 202 })
    }),
  ]
}
