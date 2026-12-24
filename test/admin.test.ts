import { env } from "cloudflare:workers"
import { runDurableObjectAlarm, runInDurableObject, SELF } from "cloudflare:test"
import { setupNetwork } from "@msw/cloudflare"
import { exportJWK, generateKeyPair, SignJWT } from "jose"
import { http, HttpResponse } from "msw"
import { afterAll, beforeAll, expect, it } from "vitest"
import * as z from "zod"
import worker from "../src/index.ts"
import { parseEnv } from "../src/protocol.ts"
import type { Env } from "../src/protocol.ts"
import { FakeGitHub, handlers } from "./fake-github.ts"

declare global {
  namespace Cloudflare {
    interface Env extends WorkerEnv {}
  }
}
type WorkerEnv = Env

const network = setupNetwork()
const github = new FakeGitHub()
const signing = await generateKeyPair("RS256", { extractable: true })
const jwk = { ...(await exportJWK(signing.publicKey)), kid: "access-jwk", alg: "RS256" }
beforeAll(() => {
  network.enable()
  network.use(
    ...handlers(() => github),
    http.get(`https://${env.ACCESS_TEAM_DOMAIN}/cdn-cgi/access/certs`, () =>
      HttpResponse.json({ keys: [jwk] }),
    ),
  )
})
afterAll(() => network.disable())

const now = () => Math.floor(Date.now() / 1000)
function assertion({
  issuer = `https://${env.ACCESS_TEAM_DOMAIN}`,
  audience = env.ACCESS_AUD ?? "",
  type = "app",
  expires = now() + 300,
} = {}) {
  return new SignJWT({ type })
    .setProtectedHeader({ alg: "RS256", kid: "access-jwk" })
    .setIssuer(issuer)
    .setAudience(audience)
    .setIssuedAt(now() - 600)
    .setExpirationTime(expires)
    .sign(signing.privateKey)
}

async function call(path: string, init: { method?: string; body?: string; token?: string } = {}) {
  const token = init.token ?? (await assertion())
  return SELF.fetch(`https://example.test${path}`, {
    method: init.method,
    body: init.body,
    headers: token ? { "cf-access-jwt-assertion": token } : {},
  })
}
const resume = (body: string, token?: string) =>
  call("/admin/resume", { method: "POST", body, token })

it("rejects administration without a valid Access identity or configuration", async () => {
  const invalid = [
    "",
    "not-a-token",
    await assertion({ issuer: "https://other.cloudflareaccess.com" }),
    await assertion({ audience: "9".repeat(64) }),
    await assertion({ type: "org" }),
    await assertion({ expires: now() - 60 }),
  ]
  for (const token of invalid) {
    expect((await call("/admin/state", { token })).status).toBe(401)
    expect((await resume('{"at":1}', token)).status).toBe(401)
  }
  expect((await call("/admin/state", { method: "POST" })).status).toBe(405)
  expect((await call("/admin/resume")).status).toBe(405)
  expect((await call("/admin")).status).toBe(404)

  const disabled = { ...env, ACCESS_TEAM_DOMAIN: undefined, ACCESS_AUD: undefined }
  const request = new Request("https://example.test/admin/state", {
    headers: { "cf-access-jwt-assertion": await assertion() },
  })
  const response = await worker.fetch(request, disabled)
  expect(response.status).toBe(404)
  expect(() => parseEnv({ ...env, ACCESS_AUD: undefined })).toThrow("ACCESS_AUD")
  expect(() => parseEnv({ ...env, ACCESS_TEAM_DOMAIN: undefined })).toThrow("ACCESS_TEAM_DOMAIN")
  expect(() => parseEnv({ ...env, ACCESS_TEAM_DOMAIN: "example.test" })).toThrow(
    "ACCESS_TEAM_DOMAIN",
  )
})

it("reports a halt and resumes merging only for the halt the operator read", async () => {
  const queue = env.QUEUE.getByName("merge-policy")
  const settle = async (ticks: number) => {
    for (let index = 0; index < ticks; index++) await runDurableObjectAlarm(queue)
  }
  const inspect = async (pr: number) => {
    github.open(pr, 100 + pr)
    const intake = { repo: 100, pr }
    await queue.fetch("https://queue.internal/intake", {
      method: "POST",
      body: JSON.stringify(intake),
    })
    await settle(8)
    const number = github.runs.length
    const response = await queue.fetch("https://queue.internal/result", {
      method: "POST",
      body: JSON.stringify(github.report(number, "auto_merge")),
    })
    expect(response.status).toBe(204)
    Object.assign(github.runs[number - 1] ?? {}, { status: "completed", conclusion: "success" })
    await settle(8)
  }
  const stateSchema = z.object({
    merge_halted: z.object({ pr: z.number(), reason: z.string(), at: z.number() }).nullable(),
    entries: z.array(z.object({ pr: z.number(), phase: z.string() })),
  })
  const state = async () => {
    const response = await call("/admin/state")
    expect(response.status).toBe(200)
    return stateSchema.parse(await response.json())
  }

  expect(await state()).toEqual({ merge_halted: null, entries: [] })
  expect((await resume('{"at":1}')).status).toBe(409)
  github.tamperNextMerge = true
  await inspect(1)
  await inspect(2)
  expect(github.merges.map(({ pr }) => pr)).toEqual([1])
  const { merge_halted: halt, entries } = await state()
  expect(halt).toMatchObject({ pr: 1, reason: expect.stringContaining("differs") })
  expect(entries).toContainEqual({ pr: 2, phase: "done" })
  const { head } = github.pull(2)
  expect(github.latestCheck("vug/merge-policy", head)?.conclusion).toBe("failure")

  for (const body of ["", "{", "{}", '{"at":"1"}', '{"at":1,"force":true}', " ".repeat(2_000)]) {
    expect((await resume(body)).status).toBe(400)
  }
  const at = halt?.at ?? 0
  expect((await resume(JSON.stringify({ at: at + 1 }))).status).toBe(409)
  expect((await state()).merge_halted).toEqual(halt)

  expect((await resume(JSON.stringify({ at }))).status).toBe(204)
  expect((await state()).merge_halted).toBeNull()
  await settle(8)
  expect(github.latestCheck("vug/merge-policy", head)?.conclusion).toBe("success")
  expect(github.merges.map(({ pr }) => pr)).toEqual([1, 2])
  await runInDurableObject(queue, (_instance, { storage }) => storage.deleteAlarm())
})
