{
  description = "Capstone: secjudge — validity of SAST vs LLM security judges";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems =
        f:
        nixpkgs.lib.genAttrs systems (
          system:
          f (
            import nixpkgs {
              inherit system;
              # CodeQL CLI is unfree; allow only that package.
              config.allowUnfreePredicate = pkg: builtins.elem (nixpkgs.lib.getName pkg) [ "codeql" ];
            }
          )
        );
    in
    {
      devShells = forAllSystems (
        pkgs:
        let
          python = pkgs.python312;

          # System tools shared by every shell.
          base = [
            python
            pkgs.uv
            pkgs.git
            pkgs.jq
            pkgs.ruff
          ];

          # Static analyzers used as the security oracle / feedback source.
          sast = [
            pkgs.semgrep
            pkgs.codeql
            pkgs.bandit
            # Specialist per-language SAST (general vs specialist comparison).
            pkgs.gosec
            pkgs.flawfinder
            pkgs.cppcheck
          ];

          shellHook = ''
            # Let uv use the Nix interpreter instead of downloading its own.
            export UV_PYTHON="${python}/bin/python3.12"
            export UV_PYTHON_DOWNLOADS=never
            export UV_PROJECT_ENVIRONMENT="$PWD/.venv"
            # Prebuilt wheels (numpy, torch, ...) need these on NixOS.
            export LD_LIBRARY_PATH="${
              pkgs.lib.makeLibraryPath [
                pkgs.stdenv.cc.cc.lib
                pkgs.zlib
              ]
            }''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
            # Semgrep: no telemetry during experiments.
            export SEMGREP_SEND_METRICS=off

            if [ -f pyproject.toml ]; then
              uv sync --quiet && source .venv/bin/activate
            fi
          '';
        in
        {
          # Full environment: Python + SAST tools + local LLM runtime.
          default = pkgs.mkShell {
            packages = base ++ sast ++ [ pkgs.ollama ];
            inherit shellHook;
          };

          # Lighter shell without CodeQL/Ollama (fast CI / lint / tests).
          ci = pkgs.mkShell {
            packages = base ++ [
              pkgs.semgrep
              pkgs.bandit
            ];
            inherit shellHook;
          };
        }
      );

      formatter = forAllSystems (pkgs: pkgs.nixfmt-rfc-style);
    };
}
