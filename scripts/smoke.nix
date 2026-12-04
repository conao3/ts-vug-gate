# Runs every executable of the realised outputs inside the Nix build sandbox.
# The request is JSON data: store paths and the nixpkgs revision for the tools.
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
    nativeBuildInputs = [
      pkgs.coreutils
      pkgs.findutils
    ];
  }
  ''
    set -u
    export HOME=$TMPDIR
    failed=0
    count=0
    for root in $roots; do
      for directory in "$root/bin" "$root/libexec"; do
        [ -d "$directory" ] || continue
        while IFS= read -r -d "" exe; do
          [ -f "$exe" ] && [ -x "$exe" ] || continue
          case "$exe" in *.so | *.so.*) continue ;; esac
          count=$((count + 1))
          status=0
          timeout 20 "$exe" --version </dev/null >stdout 2>stderr || status=$?
          if [ "$status" -eq 124 ] || [ "$status" -eq 126 ] || [ "$status" -eq 127 ] \
            || [ "$status" -ge 128 ] || grep -q 'error while loading shared libraries' stderr; then
            echo "$exe: exit $status: $(head -c 300 stderr)" >&2
            failed=1
          fi
        done < <(find "$directory" -mindepth 1 \( -type f -o -type l \) -print0 | sort -z)
      done
    done
    [ "$failed" -eq 0 ] || exit 1
    echo "$count" >$out
  ''
