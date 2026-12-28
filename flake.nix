{
  description = "connettilo - Post-quantum encrypted P2P IPv6 LAN over NAT/CGNAT";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay.url = "github:oxalica/rust-overlay";
    flake-utils.url = "github:numtide/flake-utils";
    crane.url = "github:ipetkov/crane";
  };

  outputs = { self, nixpkgs, rust-overlay, flake-utils, crane }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        overlays = [ (import rust-overlay) ];
        pkgs = import nixpkgs { inherit system overlays; };
        rust = pkgs.rust-bin.stable.latest.default.override {
          extensions = [ "rust-src" "rust-analyzer" ];
        };
        craneLib = (crane.mkLib pkgs).overrideToolchain rust;

        # Common arguments for all crane builds
        commonArgs = {
          src = craneLib.cleanCargoSource ./.;
          strictDeps = true;
          buildInputs = with pkgs; [
            pkg-config
            openssl
          ] ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isDarwin [
            pkgs.libiconv
          ];
        };

        # Build dependencies only (cached)
        cargoArtifacts = craneLib.buildDepsOnly commonArgs;

        # The actual package
        connettilo = craneLib.buildPackage (commonArgs // {
          inherit cargoArtifacts;
          doCheck = true;
        });
      in
      {
        packages = {
          default = connettilo;
          inherit connettilo;
        };

        apps = {
          default = {
            type = "app";
            program = "${connettilo}/bin/connettilo";
          };
          connettilo = {
            type = "app";
            program = "${connettilo}/bin/connettilo";
          };
        };

        devShells.default = pkgs.mkShell {
          buildInputs = with pkgs; [
            rust
            pkg-config
            openssl
          ];
          nativeBuildInputs = with pkgs; [
            rust
            cargo-edit
            cargo-watch
          ];
          env = {
            RUST_BACKTRACE = "1";
          };
        };

        checks = {
          inherit connettilo;
        };
      }
    );
}
