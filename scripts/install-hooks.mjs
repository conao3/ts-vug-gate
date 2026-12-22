import { spawnSync } from "node:child_process"
import { mkdirSync, realpathSync, writeFileSync } from "node:fs"
import { resolve } from "node:path"

const runGit = (...args) => spawnSync("git", args, { encoding: "utf8" })
const workspace = runGit("rev-parse", "--show-toplevel")
const gitDir = runGit("rev-parse", "--git-dir")
const commonDir = runGit("rev-parse", "--git-common-dir")
const isLinkedWorktree =
  gitDir.status === 0 &&
  commonDir.status === 0 &&
  realpathSync(resolve(gitDir.stdout.trim())) !== realpathSync(resolve(commonDir.stdout.trim()))

if (
  workspace.status === 0 &&
  workspace.stdout.trim() === process.cwd() &&
  !isLinkedWorktree &&
  runGit("config", "--get", "core.hooksPath").status !== 0
) {
  mkdirSync(".vite-hooks", { recursive: true })
  writeFileSync(
    ".vite-hooks/pre-commit",
    `#!/bin/sh
if [ -e /etc/NIXOS ] && command -v steam-run >/dev/null; then
  exec nix develop --command steam-run vp run check
fi
exec nix develop --command vp run check
`,
    { mode: 0o755 },
  )
  const configured = runGit("config", "--local", "core.hooksPath", ".vite-hooks")
  if (configured.status !== 0) throw new Error(configured.stderr)
}
