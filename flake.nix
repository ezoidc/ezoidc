{
  description = "Policy-based access control for environment variables using federated identities";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      version = self.shortRev or self.dirtyShortRev or "dev";
      commit = self.rev or self.dirtyRev or "0000000000000000000000000000000000000000";

      mkPackage = pkgs: pname: subPackage: pkgs.buildGoModule {
        inherit pname version;
        src = self;
        vendorHash = "sha256-tx8wGtmZPLK86TXl9icE2/fV266OlJvGX+vIF5MIsnU=";
        subPackages = [ subPackage ];
        env.CGO_ENABLED = 0;
        ldflags = [
          "-s" "-w"
          "-X github.com/ezoidc/ezoidc/pkg/static.Version=${version}"
          "-X github.com/ezoidc/ezoidc/pkg/static.Commit=${commit}"
        ];
      };
    in {
      packages = forAllSystems (pkgs:
        let
          cli = mkPackage pkgs "ezoidc" "cmd/ezoidc";
          server = mkPackage pkgs "ezoidc-server" "cmd/ezoidc-server";
        in {
          ezoidc = cli;
          ezoidc-server = server;
          default = pkgs.symlinkJoin {
            name = "ezoidc";
            paths = [ cli server ];
          };
        });
    };
}
