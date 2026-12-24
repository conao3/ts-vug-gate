# Repository instructions

The Worker (`src/`) accepts GitHub webhooks and OIDC-authenticated results from `.github/workflows/merge-policy.yml`. The `MergeQueue` Durable Object owns queue slots, run tracking, and merge serialization. Keep the callback job separate from jobs that handle candidate Git objects or build packages, and keep the cache signing key and S3 credentials in the `upload` job of `.github/workflows/publish-cache.yml`, which evaluates and builds nothing. `src/access.ts` verifies the Cloudflare Access identity of the `/admin` endpoints.

This repository is an archived reference with frozen dependencies: do not update dependencies.

`scripts/gate_inspect.py` plans, builds, and reports candidate checks with `scripts/realise.nix` and `scripts/smoke.nix`. `scripts/elf_abi.py` checks ELF closures and `scripts/starlark_loads.py` resolves shared Starlark modules. `scripts/publish.py` builds redistributable Nix store paths, then signs and uploads them to R2. The JSON requests must carry exactly the attributes that the Nix expressions read. `policy/provenance.json` and `policy/nixpkgs.json` pin provenance rules and trusted nixpkgs archive hashes. Keep the `VUG` commit SHA identical across `.github/workflows/merge-policy.yml` and `.github/workflows/publish-cache.yml`, and recompute `MANAGEMENT_SHA` and `POLICY_DIGEST` when redeploying the Worker.

Use Node 26, pnpm, and Python 3 through `nix develop`. Run `vp run check` in the development shell before committing (on NixOS, run `steam-run vp run check` for the prebuilt `workerd` and lint binaries).

Use `nix fmt` for Nix files (`nix fmt -- --fail-on-change` and `nix flake check` in CI). Update and verify `.github/workflows/actions.lock` with `gh actions-lock --no-interactive` and `gh actions-lock --verify` when changing workflow action dependencies.
