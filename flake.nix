{
  description = "Development shell for Wind";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
        "x86_64-darwin"
      ];
      forEachSystem = nixpkgs.lib.genAttrs systems;
    in
    {
      devShells = forEachSystem (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          libclang = pkgs.llvmPackages.libclang;
          clangMajor = pkgs.lib.versions.major libclang.version;
        in
        {
          default = pkgs.mkShell {
            packages = with pkgs; [
              cmake
              pkg-config
              clang
              libclang
              perl
              git
              just
              uv
            ];

            LIBCLANG_PATH = "${libclang.lib}/lib";
            BINDGEN_EXTRA_CLANG_ARGS = pkgs.lib.concatStringsSep " " (
              [
                "-isystem ${libclang.lib}/lib/clang/${clangMajor}/include"
              ]
              ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
                "-isystem ${pkgs.glibc.dev}/include"
              ]
            );
          };
        }
      );
    };
}
