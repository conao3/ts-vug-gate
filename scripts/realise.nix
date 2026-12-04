# Evaluates one planned record from JSON data only. The recipe and overlay
# wiring copy `NIX_EXPRESSION` in rust-vug `src/environment_record.rs`, so the
# gate builds the same derivation that `vug record lock` locks.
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
  base = import source {
    inherit (r) system;
    config = {
      allowUnfree = r.allow_unfree;
      permittedInsecurePackages = r.permitted_insecure;
    };
    overlays = [ ];
  };
  lib = base.lib;
  applyAt =
    final: set: path: make:
    let
      k = builtins.head path;
      rest = builtins.tail path;
      next = base: if rest == [ ] then make final base else applyAt final base rest make;
    in
    if set ? overrideScope then
      set.overrideScope (_sfinal: sprev: { ${k} = next sprev.${k}; })
    else
      set // { ${k} = next set.${k}; };
  recipe =
    pkgs: prev: o:
    let
      src = pkgs.fetchurl { inherit (o.source) url sha256; };
      patches = map (
        p:
        builtins.path {
          inherit (p) path sha256;
          recursive = false;
        }
      ) o.patches;
    in
    if o.recipe == "nix-package" then
      prev.overrideAttrs (old: {
        inherit (o) version;
        inherit src;
        patches = (old.patches or [ ]) ++ patches;
      })
    else
      pkgs.stdenv.mkDerivation {
        pname = lib.last o.attr;
        inherit (o) version;
        inherit src patches;
        nativeBuildInputs = [ pkgs.autoPatchelfHook ];
        buildInputs = [ pkgs.stdenv.cc.cc.lib ];
        dontConfigure = true;
        dontBuild = true;
        installPhase = "runHook preInstall; mkdir -p $out; cp -r . $out; runHook postInstall";
      };
  pkgs = base.appendOverlays (
    map (
      o: final: prev:
      let
        head = builtins.head o.attr;
        rest = builtins.tail o.attr;
        make = pkgs: basePackage: recipe pkgs basePackage o;
      in
      {
        ${head} = if rest == [ ] then make final prev.${head} else applyAt final prev.${head} rest make;
      }
    ) r.overlay_packages
  );
  drv = lib.getAttrFromPath r.package.attr pkgs;
in
{
  realised = {
    inherit (drv) drvPath;
    overlayDrvPaths = map (o: (lib.getAttrFromPath o.attr pkgs).drvPath) r.overlay_packages;
    outputs = builtins.listToAttrs (
      map (output: {
        name = output;
        value = drv.${output}.outPath;
      }) r.package.outputs
    );
  };
}
