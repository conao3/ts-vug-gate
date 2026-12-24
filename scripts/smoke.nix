# Runs the given entry points of the realised outputs inside the Nix build sandbox.
# The request is JSON data: store paths, the bin/ and libexec/ entry points that
# scripts/gate_inspect.py enumerated and the nixpkgs revision for the tools.
{
  request,
  nixpkgs ? null,
}:
let
  r = builtins.fromJSON request;
  source =
    if nixpkgs != null then
      nixpkgs
    else
      builtins.fetchTarball {
        url = "https://github.com/NixOS/nixpkgs/archive/${r.rev}.tar.gz";
        sha256 = r.nixpkgs_hash;
      };
  pkgs = import source {
    inherit (r) system;
    config = { };
    overlays = [ ];
  };
in
pkgs.runCommand "vug-smoke"
  {
    roots = map builtins.storePath r.paths;
    executables = pkgs.lib.concatMapStrings (path: path + "\n") r.executables;
    passAsFile = [ "executables" ];
    nativeBuildInputs = [ pkgs.coreutils ];
  }
  ''
    set -u
    failed=0
    count=0
    while IFS= read -r exe; do
      if ! [ -f "$exe" ] || ! [ -x "$exe" ]; then
        echo "$exe: not an executable file" >&2
        failed=1
        continue
      fi
      count=$((count + 1))
      run_dir=$(mktemp -d)
      status=0
      (
        cd "$run_dir" &&
          HOME="$run_dir" timeout --kill-after=5 20 "$exe" --version </dev/null >"$run_dir/stdout" 2>"$run_dir/stderr"
      ) || status=$?
      if [ "$status" -eq 124 ] || [ "$status" -eq 126 ] || [ "$status" -eq 127 ] \
        || [ "$status" -ge 128 ] || grep -q 'error while loading shared libraries' "$run_dir/stderr"; then
        echo "$exe: exit $status: $(head -c 300 "$run_dir/stderr")" >&2
        failed=1
      fi
    done <"$executablesPath"
    [ "$failed" -eq 0 ] || exit 1
    echo "$count" >$out
  ''
