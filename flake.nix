{
  description = "Project Galois (galois-rs) — Rust + CUDA devShell (NixOS / WSL2 ready)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs {
        inherit system;
        config.allowUnfree = true;
      };
      cuda = pkgs.cudaPackages;
    in
    {
      devShells.${system}.default = pkgs.mkShell {
        packages = [
          pkgs.rustc
          pkgs.cargo
          pkgs.rustfmt
          pkgs.clippy
          pkgs.pkg-config
          pkgs.binutils
          cuda.cudatoolkit
          cuda.backendStdenv.cc
        ];

        CUDA_PATH = "${cuda.cudatoolkit}";
        NVCC_CCBIN = "${cuda.backendStdenv.cc}/bin/g++";

        shellHook = ''
          export LD_LIBRARY_PATH="/usr/lib/wsl/lib:/run/opengl-driver/lib:${cuda.cudatoolkit}/lib:${cuda.cudatoolkit}/lib64:${pkgs.stdenv.cc.cc.lib}/lib:''${LD_LIBRARY_PATH:-}"
          export CUDA_ARCH="''${CUDA_ARCH:-native}"
          echo "galois-rs devShell ready | rustc: $(rustc --version) | nvcc: $(nvcc --version | tail -n 1)"
        '';
      };
    };
}
