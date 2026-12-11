{
  description = "Tonic Cardano node development environment";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      supportedSystems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs supportedSystems;
    in
    {
      packages = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
          cardanoAssets = {
            x86_64-linux = {
              arch = "amd64";
              sha256 = "530fb99986fbdccc46f9ee0dd86cabb1393b015feac9173cb731d89fa748365f";
            };
            aarch64-linux = {
              arch = "arm64";
              sha256 = "3b638c87448bf08d3680f9116ca92e876579b865c0540f8f33b5c586a02ebf8a";
            };
          };
          asset = cardanoAssets.${system};
        in
        {
          cardano-node-bundle = pkgs.stdenv.mkDerivation {
            pname = "cardano-node-bundle";
            version = "11.1.3";
            src = pkgs.fetchurl {
              url = "https://github.com/IntersectMBO/cardano-node/releases/download/11.1.3/cardano-node-11.1.3-linux-${asset.arch}.tar.gz";
              sha256 = asset.sha256;
            };
            nativeBuildInputs = [ pkgs.autoPatchelfHook ];
            buildInputs = [
              pkgs.glibc
              pkgs.gmp
              pkgs.libsodium
              pkgs.secp256k1
              pkgs.lmdb
              pkgs.ncurses
              pkgs.numactl
              pkgs.openssl
              pkgs.stdenv.cc.cc.lib
              pkgs.systemdLibs
              pkgs.zlib
            ];
            sourceRoot = ".";
            unpackPhase = ''
              mkdir -p src
              tar -xzf $src -C src
            '';
            installPhase = ''
              mkdir -p $out/bin $out/share/cardano-node
              if [ -d src/bin ]; then
                cp -a src/bin/* $out/bin/
              fi
              if [ -d src/share ]; then
                cp -a src/share/* $out/share/cardano-node/
              fi
            '';
          };
        });

      devShells = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
        in
        {
          default = pkgs.mkShell {
            packages = [
              pkgs.beamPackages.elixir
              pkgs.beamPackages.erlang
              pkgs.beamPackages.hex
              pkgs.beamPackages.rebar3
              pkgs.git
              pkgs.gnumake
              pkgs.cmake
              pkgs.jq
              pkgs.curl
              pkgs.zstd
              pkgs.snappy
              pkgs.lz4
              pkgs.rocksdb
              pkgs.util-linux
              (pkgs.python3.withPackages (ps: [ ps.jsonschema ]))
              pkgs.pkg-config
              pkgs.openssl
              self.packages.${system}.cardano-node-bundle
            ];
            shellHook = ''
              export MIX_HOME="$PWD/.mix"
              export HEX_HOME="$PWD/.mix/hex"
              export MIX_REBAR3="${pkgs.beamPackages.rebar3}/bin/rebar3"
              export MIX_ARCHIVES="${pkgs.beamPackages.hex}/lib/erlang/lib"
              export ERL_AFLAGS="-kernel shell_history enabled"
              export ERLANG_ROCKSDB_OPTS="-DWITH_SYSTEM_ROCKSDB=ON -DROCKSDB_ROOT_DIR=${pkgs.rocksdb}"
              export CMAKE_PREFIX_PATH="${pkgs.rocksdb}:${pkgs.snappy}:${pkgs.lz4}:${pkgs.zstd}''${CMAKE_PREFIX_PATH:+:$CMAKE_PREFIX_PATH}"
            '';
          };
        });
    };
}
