import { createRemoteJWKSet, jwtVerify } from "jose"
import type { AccessConfig } from "./protocol.ts"

const keySets = new Map<string, ReturnType<typeof createRemoteJWKSet>>()

function keySet(issuer: string) {
  const known = keySets.get(issuer)
  if (known) return known
  const created = createRemoteJWKSet(new URL(`${issuer}/cdn-cgi/access/certs`))
  keySets.set(issuer, created)
  return created
}

export async function verifyAccess(assertion: string | null, config: AccessConfig) {
  if (!assertion) return false
  const issuer = `https://${config.teamDomain}`
  try {
    const { payload } = await jwtVerify(assertion, keySet(issuer), {
      algorithms: ["RS256"],
      issuer,
      audience: config.audience,
      requiredClaims: ["exp", "iat"],
    })
    return payload.type === "app"
  } catch {
    return false
  }
}
