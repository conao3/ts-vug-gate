import * as z from "zod"

z.config({ jitless: true })

export const oid = z.string().regex(/^[0-9a-f]{40}$/)
export const digest = z.string().regex(/^[0-9a-f]{64}$/)
export const id = z.number().int().positive()
export const positiveIdString = z.string().regex(/^[1-9][0-9]*$/)
export const repoName = z.string().regex(/^[a-zA-Z0-9-]+\/[a-zA-Z0-9_.-]+$/)
export const targetSchema = z.object({
  repo: repoName,
  repo_id: id,
  installation_id: id,
})
export const targetsSchema = z.array(targetSchema).min(1)
export type Target = z.infer<typeof targetSchema>

export const mergeInstallationSchema = z.strictObject({
  repo_id: id,
  installation_id: id,
  branch: z.string().min(1),
})
export type MergeInstallation = z.infer<typeof mergeInstallationSchema>

export const queueLimitSchema = z.number().int().min(1).max(10)

export const candidateSchema = z.strictObject({
  repo: repoName,
  repo_id: id,
  pr: id,
  base_sha: oid,
  head_sha: oid,
  tree_oid: oid,
  policy_digest: digest,
})
export type Candidate = z.infer<typeof candidateSchema>

export const dispatchSchema = candidateSchema.extend({ id: z.uuid() })
export type Dispatch = z.infer<typeof dispatchSchema>

export const decisionSchema = z.enum(["auto_merge", "reject", "requires_approval", "incomplete"])
export type Decision = z.infer<typeof decisionSchema>

export const reportSchema = z.strictObject({
  candidate: dispatchSchema,
  decision: decisionSchema,
  review: z.string().max(65_000).optional(),
})
export type Report = z.infer<typeof reportSchema>

export type AccessConfig = { teamDomain: string; audience: string }

export type Env = {
  QUEUE: DurableObjectNamespace
  GITHUB_APP_ID: string
  GITHUB_APP_PRIVATE_KEY: string
  GITHUB_WEBHOOK_SECRET: string
  GITHUB_ACTIONS_TOKEN: string
  PUBLISH_REPO_ID?: string
  MERGE_APP_ID?: string
  MERGE_APP_PRIVATE_KEY?: string
  MERGE_INSTALLATION?: string
  APPROVER_USER_IDS?: string
  ACCESS_TEAM_DOMAIN?: string
  ACCESS_AUD?: string
  MANAGEMENT_REPO: string
  MANAGEMENT_REF: string
  MANAGEMENT_SHA: string
  MANAGEMENT_REPOSITORY_ID: string
  POLICY_DIGEST: string
  TARGETS: string
  RUNNING_PER_AUTHOR: string
  WAITING_PER_AUTHOR: string
  RUNNING_TOTAL: string
}

export type QueueLimitKey = "RUNNING_PER_AUTHOR" | "WAITING_PER_AUTHOR" | "RUNNING_TOTAL"

export function sameCandidate(left: Candidate, right: Candidate) {
  return (
    left.repo_id === right.repo_id &&
    left.repo === right.repo &&
    left.pr === right.pr &&
    left.base_sha === right.base_sha &&
    left.head_sha === right.head_sha &&
    left.tree_oid === right.tree_oid &&
    left.policy_digest === right.policy_digest
  )
}

function invalidBinding(name: string, detail: string): never {
  throw new Error(`Invalid ${name}: ${detail}`)
}

function parseJson(name: string, raw: string, expected: string): unknown {
  try {
    return JSON.parse(raw)
  } catch {
    throw new Error(`${name} must be ${expected}`)
  }
}

export function policyDigest(env: Env) {
  const parsed = digest.safeParse(env.POLICY_DIGEST)
  if (!parsed.success) invalidBinding("POLICY_DIGEST", "expected a 64-character hex SHA-256")
  return parsed.data
}

export function managementRepo(env: Env) {
  const parsed = repoName.safeParse(env.MANAGEMENT_REPO)
  if (!parsed.success) invalidBinding("MANAGEMENT_REPO", "expected owner/repository")
  return parsed.data
}

export function managementRef(env: Env) {
  const parsed = z.string().min(1).safeParse(env.MANAGEMENT_REF)
  if (!parsed.success) invalidBinding("MANAGEMENT_REF", "expected a non-empty branch name")
  return parsed.data
}

export function managementSha(env: Env) {
  const parsed = oid.safeParse(env.MANAGEMENT_SHA)
  if (!parsed.success) invalidBinding("MANAGEMENT_SHA", "expected a 40-character hex commit SHA")
  return parsed.data
}

export function managementRepositoryId(env: Env) {
  const parsed = positiveIdString.safeParse(env.MANAGEMENT_REPOSITORY_ID)
  if (!parsed.success) {
    invalidBinding("MANAGEMENT_REPOSITORY_ID", "expected a positive numeric GitHub repository ID")
  }
  return parsed.data
}

export function publishRepoId(env: Env) {
  if (!env.PUBLISH_REPO_ID) return null
  const parsed = positiveIdString.safeParse(env.PUBLISH_REPO_ID)
  if (!parsed.success) {
    invalidBinding("PUBLISH_REPO_ID", "expected a positive numeric GitHub repository ID")
  }
  return id.parse(Number(parsed.data))
}

export function mergeInstallation(env: Env): MergeInstallation | null {
  if (!env.MERGE_INSTALLATION) return null
  const value = parseJson("MERGE_INSTALLATION", env.MERGE_INSTALLATION, "a JSON object")
  const parsed = mergeInstallationSchema.safeParse(value)
  if (!parsed.success) {
    invalidBinding(
      "MERGE_INSTALLATION",
      "expected an object with positive repo_id, installation_id, and non-empty branch",
    )
  }
  return parsed.data
}

export function approverUserIds(env: Env) {
  if (!env.APPROVER_USER_IDS) return new Set<number>()
  const value = parseJson(
    "APPROVER_USER_IDS",
    env.APPROVER_USER_IDS,
    "a JSON array of GitHub user IDs",
  )
  const parsed = z.array(id).safeParse(value)
  if (!parsed.success) {
    invalidBinding("APPROVER_USER_IDS", "expected a JSON array of positive integer GitHub user IDs")
  }
  return new Set(parsed.data)
}

export function accessConfig(env: Env): AccessConfig | null {
  if (!env.ACCESS_TEAM_DOMAIN && !env.ACCESS_AUD) return null
  const teamDomain = z
    .string()
    .regex(/^[a-z0-9][a-z0-9-]*\.cloudflareaccess\.com$/)
    .safeParse(env.ACCESS_TEAM_DOMAIN)
  if (!teamDomain.success) {
    invalidBinding("ACCESS_TEAM_DOMAIN", "expected <team>.cloudflareaccess.com")
  }
  const audience = digest.safeParse(env.ACCESS_AUD)
  if (!audience.success) {
    invalidBinding("ACCESS_AUD", "expected the 64-character hex audience tag of the application")
  }
  return { teamDomain: teamDomain.data, audience: audience.data }
}

export function targets(env: Env) {
  const value = parseJson("TARGETS", env.TARGETS, "a non-empty JSON array of target repositories")
  const parsed = targetsSchema.safeParse(value)
  if (!parsed.success) {
    invalidBinding(
      "TARGETS",
      "expected a non-empty array of { repo, repo_id, installation_id } objects",
    )
  }
  return parsed.data
}

export function queueLimit(env: Env, key: QueueLimitKey) {
  const raw = env[key]
  if (!/^[0-9]+$/.test(raw)) invalidBinding(key, "expected an integer between 1 and 10")
  const parsed = queueLimitSchema.safeParse(Number(raw))
  if (!parsed.success) invalidBinding(key, "expected an integer between 1 and 10")
  return parsed.data
}

export function parseEnv(env: Env) {
  if (!positiveIdString.safeParse(env.GITHUB_APP_ID).success) {
    invalidBinding("GITHUB_APP_ID", "expected a positive numeric GitHub App ID")
  }
  if (!env.GITHUB_APP_PRIVATE_KEY) {
    invalidBinding("GITHUB_APP_PRIVATE_KEY", "expected a non-empty private key")
  }
  if (!env.GITHUB_WEBHOOK_SECRET) {
    invalidBinding("GITHUB_WEBHOOK_SECRET", "expected a non-empty webhook secret")
  }
  if (!env.GITHUB_ACTIONS_TOKEN) {
    invalidBinding("GITHUB_ACTIONS_TOKEN", "expected a non-empty GitHub Actions token")
  }
  const mergeConfig = mergeInstallation(env)
  if (mergeConfig) {
    if (!positiveIdString.safeParse(env.MERGE_APP_ID).success) {
      invalidBinding("MERGE_APP_ID", "expected a positive numeric GitHub App ID")
    }
    if (!env.MERGE_APP_PRIVATE_KEY) {
      invalidBinding("MERGE_APP_PRIVATE_KEY", "expected a non-empty private key")
    }
    if (env.MERGE_APP_ID === env.GITHUB_APP_ID) {
      invalidBinding("MERGE_APP_ID", "the inspection and merge Apps must have different identities")
    }
  } else if (
    env.MERGE_APP_ID !== undefined &&
    !positiveIdString.safeParse(env.MERGE_APP_ID).success
  ) {
    invalidBinding("MERGE_APP_ID", "expected a positive numeric GitHub App ID")
  }
  return {
    targets: targets(env),
    policyDigest: policyDigest(env),
    managementRepo: managementRepo(env),
    managementRef: managementRef(env),
    managementSha: managementSha(env),
    managementRepositoryId: managementRepositoryId(env),
    publishRepoId: publishRepoId(env),
    mergeInstallation: mergeConfig,
    approverUserIds: approverUserIds(env),
    access: accessConfig(env),
    runningPerAuthor: queueLimit(env, "RUNNING_PER_AUTHOR"),
    waitingPerAuthor: queueLimit(env, "WAITING_PER_AUTHOR"),
    runningTotal: queueLimit(env, "RUNNING_TOTAL"),
  }
}
