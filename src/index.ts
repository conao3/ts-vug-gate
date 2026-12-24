import { createRemoteJWKSet, jwtVerify } from "jose"
import * as z from "zod"
import { verifyAccess } from "./access.ts"
import { workflow } from "./github.ts"
import { id, parseEnv, reportSchema } from "./protocol.ts"
import type { Env } from "./protocol.ts"

export { MergeQueue } from "./queue.ts"

const encoder = new TextEncoder()
const decoder = new TextDecoder()
const issuer = "https://token.actions.githubusercontent.com"
const keys = createRemoteJWKSet(new URL(`${issuer}/.well-known/jwks`))
const MAX_WEBHOOK_BYTES = 5 * 1024 * 1024
const MAX_RESULT_BYTES = 256 * 1024
const MAX_RESUME_BYTES = 1024
const resumeSchema = z.strictObject({ at: z.number().int().positive() })
const envelope = z.object({
  repository: z.object({ id, default_branch: z.string().min(1).optional() }),
  number: id.optional(),
  ref: z.string().optional(),
})

class BodyTooLargeError extends Error {
  constructor(maxBytes: number) {
    super(`Request body exceeds ${maxBytes} bytes`)
  }
}

class InvalidContentLengthError extends Error {
  constructor() {
    super("Invalid Content-Length header")
  }
}

async function readBodyWithLimit(request: Request, maxBytes: number): Promise<ArrayBuffer> {
  const header = request.headers.get("content-length")
  if (header !== null) {
    if (!/^[0-9]+$/.test(header.trim())) {
      throw new InvalidContentLengthError()
    }
    const declared = Number(header.trim())
    if (!Number.isSafeInteger(declared) || declared > maxBytes) {
      throw new BodyTooLargeError(maxBytes)
    }
  }
  if (!request.body) return new ArrayBuffer(0)
  const reader = request.body.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  try {
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      total += value.byteLength
      if (total > maxBytes) {
        await reader.cancel()
        throw new BodyTooLargeError(maxBytes)
      }
      chunks.push(value)
    }
  } finally {
    reader.releaseLock()
  }
  const merged = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    merged.set(chunk, offset)
    offset += chunk.byteLength
  }
  return merged.buffer
}

async function verifyWebhook(body: ArrayBuffer, signature: string | null, secret: string) {
  if (!secret || !signature || !/^sha256=[0-9a-f]{64}$/.test(signature)) return false
  const digest = Uint8Array.from(signature.slice(7).match(/../g) ?? [], (byte) =>
    Number.parseInt(byte, 16),
  )
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["verify"],
  )
  return crypto.subtle.verify("HMAC", key, digest, body)
}

async function workflowRun(authorization: string | null, config: ReturnType<typeof parseEnv>) {
  if (!authorization?.startsWith("Bearer ")) return null
  try {
    const { payload } = await jwtVerify(authorization.slice(7), keys, {
      algorithms: ["RS256"],
      issuer,
      audience: "vug-gate-result",
      requiredClaims: ["exp", "iat"],
      maxTokenAge: "10 minutes",
    })
    if (
      payload.repository !== config.managementRepo ||
      payload.repository_id !== config.managementRepositoryId ||
      payload.workflow_ref !==
        `${config.managementRepo}/.github/workflows/${workflow}@refs/heads/${config.managementRef}` ||
      payload.workflow_sha !== config.managementSha ||
      payload.sha !== config.managementSha ||
      payload.event_name !== "workflow_dispatch" ||
      payload.run_attempt !== "1" ||
      payload.runner_environment !== "github-hosted" ||
      typeof payload.run_id !== "string" ||
      !/^[1-9][0-9]*$/.test(payload.run_id)
    )
      return null
    return id.parse(Number(payload.run_id))
  } catch {
    return null
  }
}

async function readJson(request: Request, maxBytes: number): Promise<unknown> {
  let body: ArrayBuffer
  try {
    body = await readBodyWithLimit(request, maxBytes)
  } catch (error) {
    if (error instanceof InvalidContentLengthError || error instanceof BodyTooLargeError)
      return null
    throw error
  }
  try {
    return JSON.parse(decoder.decode(body))
  } catch {
    return null
  }
}

async function admin(request: Request, env: Env, path: "/admin/state" | "/admin/resume") {
  const { access } = parseEnv(env)
  if (!access) return new Response(null, { status: 404 })
  if (request.method !== (path === "/admin/state" ? "GET" : "POST")) {
    return new Response(null, { status: 405 })
  }
  if (!(await verifyAccess(request.headers.get("cf-access-jwt-assertion"), access))) {
    return new Response("Invalid Access identity", { status: 401 })
  }
  const stub = env.QUEUE.getByName("merge-policy")
  if (path === "/admin/state") return stub.fetch(`https://queue.internal${path}`)
  const resume = resumeSchema.safeParse(await readJson(request, MAX_RESUME_BYTES))
  if (!resume.success) return new Response("Invalid resume request", { status: 400 })
  return stub.fetch(`https://queue.internal${path}`, {
    method: "POST",
    body: JSON.stringify(resume.data),
  })
}

export default {
  async fetch(request: Request, env) {
    const path = new URL(request.url).pathname
    if (path === "/admin/state" || path === "/admin/resume") return admin(request, env, path)
    if (path !== "/webhook" && path !== "/result") {
      return new Response(null, { status: 404 })
    }
    if (request.method !== "POST") return new Response(null, { status: 405 })
    const config = parseEnv(env)
    const stub = env.QUEUE.getByName("merge-policy")
    if (path === "/webhook") {
      let body: ArrayBuffer
      try {
        body = await readBodyWithLimit(request, MAX_WEBHOOK_BYTES)
      } catch (error) {
        if (error instanceof InvalidContentLengthError) {
          return new Response("Invalid Content-Length", { status: 400 })
        }
        if (error instanceof BodyTooLargeError) {
          return new Response("Content Too Large", { status: 413 })
        }
        throw error
      }
      if (
        !(await verifyWebhook(
          body,
          request.headers.get("x-hub-signature-256"),
          env.GITHUB_WEBHOOK_SECRET,
        ))
      ) {
        return new Response("Invalid signature", { status: 401 })
      }
      const kind = request.headers.get("x-github-event")
      if (kind !== "pull_request" && kind !== "push") return new Response(null, { status: 204 })
      let json: unknown = null
      try {
        json = JSON.parse(decoder.decode(body))
      } catch {
        json = null
      }
      const parsed = envelope.safeParse(json)
      if (!parsed.success || (kind === "pull_request" && !parsed.data.number)) {
        return new Response("Invalid event", { status: 400 })
      }
      if (
        kind === "push" &&
        parsed.data.ref !== undefined &&
        parsed.data.repository.default_branch !== undefined &&
        parsed.data.ref !== `refs/heads/${parsed.data.repository.default_branch}`
      ) {
        return new Response(null, { status: 204 })
      }
      if (
        kind === "push" &&
        parsed.data.ref !== undefined &&
        !parsed.data.ref.startsWith("refs/heads/")
      ) {
        return new Response(null, { status: 204 })
      }
      return stub.fetch("https://queue.internal/intake", {
        method: "POST",
        body: JSON.stringify({
          repo: parsed.data.repository.id,
          pr: kind === "pull_request" ? parsed.data.number : undefined,
        }),
      })
    }
    let body: ArrayBuffer
    try {
      body = await readBodyWithLimit(request, MAX_RESULT_BYTES)
    } catch (error) {
      if (error instanceof InvalidContentLengthError) {
        return new Response("Invalid Content-Length", { status: 400 })
      }
      if (error instanceof BodyTooLargeError) {
        return new Response("Content Too Large", { status: 413 })
      }
      throw error
    }
    const run = await workflowRun(request.headers.get("authorization"), config)
    if (run === null) return new Response("Invalid workflow identity", { status: 401 })
    let json: unknown = null
    try {
      json = JSON.parse(decoder.decode(body))
    } catch {
      json = null
    }
    const report = reportSchema.safeParse(json)
    if (!report.success) return new Response("Invalid result", { status: 400 })
    return stub.fetch("https://queue.internal/result", {
      method: "POST",
      body: JSON.stringify({ run, report: report.data }),
    })
  },
} satisfies ExportedHandler<Env>
