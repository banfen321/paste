{
  description = "paste: self-hosted, end-to-end encrypted file and text sharing";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
      forAll = f: nixpkgs.lib.genAttrs systems (s: f nixpkgs.legacyPackages.${s});
    in {
      packages = forAll (pkgs: rec {
        paste = pkgs.buildGoModule {
          pname = "paste";
          version = "0.1.0";
          src = ./.;
          subPackages = [ "cmd/paste" ];
          vendorHash = "sha256-1dlNnL/825VYskXBPRYrQxBQB7ZPH8wJItCV/Q/hais="; # update when go.mod/go.sum change: build once with lib.fakeHash and copy "got:"
          env.CGO_ENABLED = "0";
          ldflags = [ "-s" "-w" "-X main.Version=${self.shortRev or "dev"}" ];
          meta = {
            description = "Self-hosted, end-to-end encrypted file and text sharing";
            license = with pkgs.lib.licenses; [ mit asl20 ];
            mainProgram = "paste";
          };
        };
        default = paste;
      });
      devShells = forAll (pkgs: {
        default = pkgs.mkShell { packages = [ pkgs.go pkgs.nodejs pkgs.p7zip pkgs.kubernetes-helm ]; };
      });
    };
}
