{
  inputs = {
    v_flakes.url = "github:valeratrades/v_flakes?ref=v1.6";
  };
  outputs = { self, v_flakes }:
    let
      inherit (v_flakes) flake-utils pre-commit-hooks rust-overlay;
    in
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = import v_flakes.default_nixpkgs {
          inherit system;
          overlays = [ (import rust-overlay) ];
          config.allowUnfree = true;
        };
        # Canonical toolchain pinned in v_flakes — byte-identical across repos, so
        # the nix store dedups it and sccache cross-references compilations.
        rust = v_flakes.rs.default_nightly system;
        # Lean toolchain for the production image build: rustc + cargo + std only,
        # keeping the fat dev toolchain out of the release closure (mirrors site_conductor).
        rustBuild = pkgs.rust-bin.selectLatestNightlyWith (toolchain: toolchain.minimal);
        pname = "concierge";
        runnerCargo = (builtins.fromTOML (builtins.readFile ./runner/Cargo.toml)).package;

        rs = v_flakes.rs { inherit pkgs rust; };
        js = v_flakes.js { inherit pkgs; packages = [ "web" "sdk" ]; };
        oldestSupportedVersion = "nightly-2026-06-29";
        github = v_flakes.github {
          inherit pkgs pname rs js;
          enable = true;
          jobs.default = true;
          jobs.errors.exclude = [ "web-test" ]; # web/ has no tests
          jobs.errors.augment = [ (js.script "web" "i18n:check") { name = "checks"; builds = checks; } ];
          jobs.warnings.exclude = [
            "sdk-lint" # sdk/ has no linter
            "code-duplication"
          ];
          jobs.warnings.augment = [{
            name = "code-duplication";
            args.excludePatterns = [
              "projection/src/sqlite.rs" # pg.rs's store in SQLite's dialect
            ];
          }];
          # Public repo → public Cachix (`ev-invest`); pull deps + push built paths.
          cache = { cachix = "ev-invest"; };
          inherit oldestSupportedVersion;
          containerRelease = { };
          gitignore.extra = ''
            ## Local Postgres
            .pg/
            ## Env
            .env
            .env.local
            ## App config
            /config.toml
            config.toml
            ## LLMs
            AGENTS.md
            CLAUDE.md
            .claude/
          '';
        };
        combined = v_flakes.utils.combine { inherit rust; modules = [ rs js github ]; };

        # ── production runner: binary + OCI image ───────────────────────────
        rustPlatform = pkgs.makeRustPlatform { cargo = rustBuild; rustc = rustBuild; };
        conciergeSrc = pkgs.lib.cleanSourceWith {
          src = ./.;
          # .cargo holds dev-only accelerators (sccache rustc-wrapper) the hermetic
          # sandbox lacks — let nix's vendor config drive the build instead.
          # web/ has a derivation of its own (webMfe below); left in here, every frontend
          # edit would rebuild the binary. Matched as a path: `runner/src/web` is Rust.
          # sdk/ (the npm package) ships through npm, never in the image.
          filter = path: _type:
            ! builtins.elem (baseNameOf path) [ "target" ".direnv" ".git" ".cargo" "tmp" "result" ]
            && path != toString ./web
            && path != toString ./sdk;
        };
        conciergeBin = rustPlatform.buildRustPackage {
          pname = runnerCargo.name;
          version = runnerCargo.version;
          src = conciergeSrc;
          cargoLock = {
            lockFile = ./Cargo.lock;
            # ev_lib is a git dep (patched via [patch.crates-io]); allowBuiltinFetchGit
            # lets Nix fetch it directly instead of requiring an outputHashes entry.
            allowBuiltinFetchGit = true;
          };
          cargoBuildFlags = [ "-p" "concierge" "--bin" "concierge" ];
          nativeBuildInputs = with pkgs; [ protobuf pkg-config ];
          buildInputs = [ pkgs.openssl ];
          PROTOC = "${pkgs.protobuf}/bin/protoc";
          doCheck = false;
          meta.description = "the concierge binary";
        };
        # ── the platform's micro-frontends (web/ → /mfe/concierge/*) ──────────────
        # Built only when web/ exists: it lands with EV-Main/concierge#128, and main must
        # keep evaluating until then. Once it does exist, a missing lockfile is a hard
        # error rather than an image quietly shipped without the bundles: importNpmLock
        # builds node_modules from package-lock.json alone, with no hash to drift.
        hasWeb = builtins.pathExists ./web/package.json;
        webMfe =
          if !(builtins.pathExists ./web/package-lock.json) then
            throw "web/package-lock.json is missing: run `npm install` in web/ and commit the lockfile"
          else
            pkgs.buildNpmPackage {
              pname = "concierge-web";
              version = runnerCargo.version;
              src = pkgs.lib.cleanSourceWith {
                src = ./web;
                filter = path: _type: ! builtins.elem (baseNameOf path) [ "node_modules" "dist" ".build" ];
              };
              npmDeps = pkgs.importNpmLock { npmRoot = ./web; };
              npmConfigHook = pkgs.importNpmLock.npmConfigHook;
              # Read by web/scripts/config.mjs and inlined into the bundles: build-time,
              # public values only. The Turnstile site key is the public half of the widget
              # banking's cabinet already serves on evinvest.ltd; the scope hosts must be
              # added to that widget's hostnames in the Cloudflare console.
              env = {
                EV_PUBLIC_ORIGIN = "https://evinvest.ltd";
                EV_TURNSTILE_SITEKEY = "0x4AAAAAAFSnp3-3WadT45qx";
                EV_MFE_BASE_PATH = "/mfe/concierge/";
              };
              installPhase = ''
                runHook preInstall
                mkdir -p $out/share/concierge
                cp -r dist $out/share/concierge/web
                runHook postInstall
              '';
              meta.description = "the platform's micro-frontends, web/ built";
            };
        # Where the bundles sit inside the image; WEB_MFE_DIR below points here.
        webMfeDir = "/share/concierge/web";
        # The image is joined with lndir, which links every FILE of a real directory
        # separately, so putting webMfe in `contents` made /share/concierge/web a plain
        # directory of per-file links into /nix/store. mfe.rs canonicalises each served
        # file and rejects any that leaves canonical(WEB_MFE_DIR) (traversal guard), so
        # every bundle 404ed. One symlink to the whole store directory is kept as a
        # symlink by lndir: canonical(WEB_MFE_DIR) becomes the store directory itself and
        # the files really are inside it.
        # Asserted here rather than in a separate check, so no image is built with a layout mfe.rs rejects.
        webMfeRoot = pkgs.runCommand "concierge-web-root" { } ''
          mkdir -p $out/share/concierge
          ln -s ${webMfe}/share/concierge/web $out${webMfeDir}
          root=$out${webMfeDir}
          [ -f "$root/registry.json" ] || { echo "registry.json missing" >&2; exit 1; }
          base="$(readlink -f "$root")"
          for f in "$root"/*; do
            case "$(readlink -f "$f")" in "$base"/*) ;; *) echo "$f escapes $base" >&2; exit 1 ;; esac
          done
        '';

        checks = pkgs.lib.optionalAttrs hasWeb { web-root = webMfeRoot; };
        # ONE container: the runner binary serves gRPC (:55670), the auth web
        # surface (:55671) AND the bridge seams over TLS (:55672) in-process. The
        # contract's port/healthPath describe the web surface (http probes); gitops
        # patches the Service to expose the others.
        # Secret env (signing key, JWKS, Google/GitHub OAuth, bridge token, Turnstile) arrives via
        # the automatic optional `kubernetes-concierge` envFrom — never baked in.
        # Topology literals are set directly as contract env vars (read by
        # ev::settings! from_env). deploy/config.nix is kept for reference only.
        containerStd = v_flakes.container.implement {
          inherit pkgs;
          containers."" = {
            secretEnv = {
              AUTH_JWKS_JSON = "required";
              AUTH_SIGNING_KEY_PEM = "required";
              BRIDGE_SERVICE_TOKEN = "required";
              BRIDGE_TLS_CERT_PEM = "required";
              BRIDGE_TLS_KEY_PEM = "required";
              DATABASE_URL = "required";
              GOOGLE_CLIENT_ID = "required";
              GOOGLE_CLIENT_SECRET = "required";
              REDIS_URL = "required";
              SENTRY_DSN = "required";
              SMTP_PASSWORD = "required";
              TURNSTILE_SECRET = "required";
              BRIDGE_TLS_CLIENT_CA_PEM = "optional";
              CONNECTION_SEAL_KEY = "optional";
              DIDIT_API_KEY = "optional";
              DIDIT_WEBHOOK_SECRET = "optional";
              GITHUB_CLIENT_SECRET = "optional";
              KYC_IDENTITY_PEPPER = "optional";
              RP_CLIENT_SECRET_INVEST = "optional";
              RP_CLIENT_SECRET_SA = "optional";
              RP_CLIENT_SECRET_TEDI = "optional";
              SECOND_FACTOR_SEAL_KEY = "optional";
              SERVICE_TOKEN = "optional";
            };
            port = 55671;
            healthPath = "/health";
            criticality = "normal";
            entrypoint = [ "/bin/concierge" ];
            contents = [ conciergeBin ] ++ pkgs.lib.optional hasWeb webMfeRoot;
            env = {
              DATABASE_URL = "postgres://evinvest@10.42.0.1:5432/concierge";
              REDIS_URL = "redis://10.42.0.1:6379/1";
              # The inbound verifier dials its own in-process Jwks RPC over loopback.
              AUTH_JWKS_GRPC_ENDPOINT = "http://127.0.0.1:55670";
              AUTH_SIGNING_KID = "prod-1";
              RUST_LOG = "info";
              # These env vars are read directly by ev::settings! (from_env).
              # deploy/config.nix is kept for reference.
              BIND = "0.0.0.0:55670";
              WEB_BIND = "0.0.0.0:55671";
              # The service seams (UserEvents + the scope seams) over TLS, on a SECOND
              # port (EV-invest/banking#199, phase 2). Not TLS on 55670: that port has
              # three cleartext callers — the in-process JWKS verifier above, the cabinet
              # BFF (banking CONCIERGE_GRPC_ADDR) and gRPC-Web — that would all have to
              # move at once. The PEM files are the sops keys BRIDGE_TLS_CERT_PEM /
              # BRIDGE_TLS_KEY_PEM of the kubernetes-concierge Secret, which devops mounts
              # one file per key under /etc/settings/<KEY>. Rollout order: the keys land
              # in rpi5.nix (scopes.nix) and the host is rebuilt BEFORE this release —
              # the binary refuses to boot when the files are missing — then devops opens
              # 55672 in the concierge Service and NetworkPolicy, then banking switches
              # CONCIERGE_BRIDGE_ADDR to https://concierge:55672 with the CA pinned.
              BRIDGE_TLS_BIND = "0.0.0.0:55672";
              BRIDGE_TLS_CERT_PEM_FILE = "/etc/settings/BRIDGE_TLS_CERT_PEM";
              BRIDGE_TLS_KEY_PEM_FILE = "/etc/settings/BRIDGE_TLS_KEY_PEM";
              PUBLIC_ORIGIN = "https://evinvest.ltd";
              APP_ENV = "production";
              # Gmail rejects a From that isn't the authenticated mailbox, so this
              # pair must stay in step with `mail_from`'s default. The mailbox is
              # admin@, shared with site_conductor and landing; devops maps its App
              # Password (`site_conductor_smtp_password`) to SMTP_PASSWORD.
              SMTP_HOST = "smtp.gmail.com";
              SMTP_USERNAME = "admin@evinvest.ltd";
            } // pkgs.lib.optionalAttrs hasWeb {
              # Unset (no web/ yet) leaves /mfe/concierge/* unmounted, which the binary allows.
              WEB_MFE_DIR = webMfeDir;
            };
          };
        };
        pre-commit-check = pre-commit-hooks.lib.${system}.run {
          src = ./.;
          hooks = {
            treefmt = {
              enable = true;
              packageOverrides.treefmt = pkgs.treefmt;
              # Auto-format and re-stage instead of failing the commit; resolved from
              # PATH (the dev shell provides treefmt) so the generated hook survives
              # store-path churn. Mirrors banking's hook shape.
              entry = pkgs.lib.mkForce "bash -c 'treefmt --no-cache \"$@\" && git add -u' --";
              # `git add -u` needs exclusive access to the index lock.
              require_serial = true;
            };
          };
        };

        # ── ev_invest dev topology (single source of truth for ports) ───────
        # ONE postgres + ONE redis serve every sibling repo (banking mirrors these
        # values in its flake). Postgres database name == app name. Redis has no
        # named dbs — numeric mapping: 0=banking, 1=concierge.
        ports = {
          POSTGRES_PORT = "5432";
          REDIS_PORT = "6379";
          CONCIERGE_PORT = "55670";
          # The site-level auth HTTP surface (runner/src/web); the conductor
          # rewrites /api/auth/* + /api/callback/auth/* here.
          CONCIERGE_WEB_PORT = "55671";
          # banking's wallet host; its pages ask this plane for step-up proofs.
          CABINET_FRONTEND_PORT = "50061";
        };
        # DEFAULTS, not overrides: anything already set in the environment (or a
        # sourced `.env`) wins — machines with non-standard ports stay working.
        portEnv = pkgs.lib.concatStrings (pkgs.lib.mapAttrsToList (n: v: "export ${n}=\"\${${n}:-${v}}\"\n") ports);

        # ── shared shims ────────────────────────────────────────────────────
        # rust-lld (wasm32 linker) embeds the wrong rpath on macOS — it looks for
        # libLLVM.dylib in bin/../lib/ but Nix puts it one level up in lib/.
        # The FALLBACK var only kicks in when normal resolution fails — exactly
        # rust-lld's case, never clang's (which would otherwise be forced onto
        # rustc's older libLLVM when linking host proc-macros).
        dyldFallback = ''export DYLD_FALLBACK_LIBRARY_PATH="${rust}/lib''${DYLD_FALLBACK_LIBRARY_PATH:+:$DYLD_FALLBACK_LIBRARY_PATH}"'';
        # tonic-build / prost-build shell out to protoc; point them at nixpkgs'.
        protocEnv = ''export PROTOC="${pkgs.protobuf}/bin/protoc"'';

        # ── concierge (the modular-monolith runner: all gRPC modules in-process) ──
        # Runs the `concierge` binary, which mounts the auth/directory/notification/
        # log modules as in-process gRPC services and applies its DB migrations on
        # boot. Ensures the SHARED postgres + redis first, then fills topology
        # defaults; anything already set in the environment or `.env` wins.
        runConcierge = pkgs.writeShellApplication {
          name = "run-concierge";
          runtimeInputs = with pkgs; [ rust clang mold pkg-config protobuf git ];
          text = ''
            ${dyldFallback}
            ${protocEnv}
            repo="$(git rev-parse --show-toplevel)"
            cd "$repo"

            ${runPostgres}/bin/run-postgres
            ${runRedis}/bin/run-redis

            set -a
            if [ -f .env ]; then
              # shellcheck disable=SC1091
              . .env
            fi
            set +a

            ${portEnv}
            export DATABASE_URL="''${DATABASE_URL:-postgres://postgres@localhost:$POSTGRES_PORT/concierge}"
            # Env aliases mirror AppConfig field names (ev::settings! from_env).
            export BIND="''${BIND:-0.0.0.0:$CONCIERGE_PORT}"
            export WEB_BIND="''${WEB_BIND:-0.0.0.0:$CONCIERGE_WEB_PORT}"
            export REDIS_URL="''${REDIS_URL:-redis://127.0.0.1:$REDIS_PORT/1}"
            # The inbound verifier dials its own in-process Jwks RPC.
            export AUTH_JWKS_GRPC_ENDPOINT="''${AUTH_JWKS_GRPC_ENDPOINT:-http://127.0.0.1:$CONCIERGE_PORT}"
            # Shared bridge token the banking money plane presents on PullUserLifecycle.
            export BRIDGE_SERVICE_TOKEN="''${BRIDGE_SERVICE_TOKEN:-dev-bridge-token}"
            # ev::settings! defaults to "development"/None for Option fields;
            # dev topology is owned here, deploy/config.nix kept for reference.
            export APP_ENV="''${APP_ENV:-development}"
            export PUBLIC_ORIGIN="''${PUBLIC_ORIGIN:-http://localhost:58843}"
            # Cloudflare's always-pass test secret: the check still runs, against Cloudflare.
            export TURNSTILE_SECRET="''${TURNSTILE_SECRET:-1x0000000000000000000000000000000AA}"
            export STEPUP_PROOF_ORIGINS="''${STEPUP_PROOF_ORIGINS:-$PUBLIC_ORIGIN,http://localhost:$CABINET_FRONTEND_PORT}"
            state="''${XDG_STATE_HOME:-$HOME/.local/state}/ev_invest"
            if [ -z "''${SECOND_FACTOR_SEAL_KEY_FILE:-}" ]; then
              export SECOND_FACTOR_SEAL_KEY_FILE="$state/concierge-seal.key"
              # Never rotated: a new key orphans every sealed factor.
              [ -s "$SECOND_FACTOR_SEAL_KEY_FILE" ] || (umask 077 && head -c32 /dev/urandom | base64 > "$SECOND_FACTOR_SEAL_KEY_FILE")
            fi
            # Required once GITHUB_CLIENT_ID is set (docs/CONNECTIONS.md); a key of its own, never rotated either.
            if [ -z "''${CONNECTION_SEAL_KEY_FILE:-}" ]; then
              export CONNECTION_SEAL_KEY_FILE="$state/concierge-connection-seal.key"
              [ -s "$CONNECTION_SEAL_KEY_FILE" ] || (umask 077 && head -c32 /dev/urandom | base64 > "$CONNECTION_SEAL_KEY_FILE")
            fi
            export RUST_LOG="''${RUST_LOG:-info,concierge=debug,evconcierge_auth=debug}"
            exec cargo run -p concierge
          '';
        };

        # ── shared Redis (ensure-running) ───────────────────────────────────
        # ONE instance for all ev_invest repos (numeric dbs: 0=banking, 1=concierge),
        # daemonized under the user state dir so no repo's dev-stack exit can yank it
        # out from under the siblings. Stop: redis-cli -p $REDIS_PORT shutdown nosave
        runRedis = pkgs.writeShellApplication {
          name = "run-redis";
          runtimeInputs = with pkgs; [ redis coreutils ];
          text = ''
            ${portEnv}
            state="''${XDG_STATE_HOME:-$HOME/.local/state}/ev_invest"
            mkdir -p "$state/redis"
            if ! redis-cli -p "$REDIS_PORT" ping >/dev/null 2>&1; then
              # AOF on: auth sessions + refresh families live here, and without
              # persistence every redis restart signs everyone out.
              redis-server --port "$REDIS_PORT" --dir "$state/redis" --save "" --appendonly yes \
                --daemonize yes --logfile "$state/redis/log"
            fi
            echo "redis ready on 127.0.0.1:$REDIS_PORT"
          '';
        };

        # ── shared Postgres (ensure-running) ────────────────────────────────
        # ONE trust-auth cluster for all ev_invest repos, under the user state dir —
        # NOT the repo. Started detached (same reasoning as redis above); each repo's
        # runner only ensures its own databases exist (database name == app name).
        # Stop: pg_ctl -D ~/.local/state/ev_invest/pg/data stop
        runPostgres = pkgs.writeShellApplication {
          name = "run-postgres";
          runtimeInputs = with pkgs; [ postgresql coreutils gnugrep util-linux ];
          text = ''
            ${portEnv}
            state="''${XDG_STATE_HOME:-$HOME/.local/state}/ev_invest"
            export PGDATA="$state/pg/data"
            sockets="$state/pg/sockets"
            dbs="''${PGDATABASES:-concierge}"
            mkdir -p "$sockets"

            # Serialize sibling repos racing to first-boot the shared cluster.
            exec 9>"$state/pg.lock"
            flock 9

            if ! pg_isready --host="$sockets" --port="$POSTGRES_PORT" --quiet; then
              # TCP answering while our socket is silent = some OTHER cluster owns
              # the port — refuse rather than silently use the wrong database.
              if pg_isready --host=127.0.0.1 --port="$POSTGRES_PORT" --quiet; then
                echo "error: 127.0.0.1:$POSTGRES_PORT serves a postgres that is not the shared ev_invest cluster" >&2
                exit 1
              fi
              if [ ! -s "$PGDATA/PG_VERSION" ]; then
                echo "initialising shared postgres cluster in $PGDATA"
                initdb --username=postgres --auth=trust --pgdata="$PGDATA" >/dev/null
              fi
              chmod 0700 "$PGDATA"
              # 9>&-: the daemon must NOT inherit the lock fd, or it would hold the
              # flock for its whole lifetime and deadlock every future ensure run.
              pg_ctl -D "$PGDATA" -l "$state/pg/log" -o "-k $sockets -h 127.0.0.1 -p $POSTGRES_PORT" start 9>&-
            fi

            for db in $dbs; do
              if ! psql --host="$sockets" --port="$POSTGRES_PORT" --username=postgres --dbname=postgres \
                     --tuples-only --no-align \
                     --command "SELECT 1 FROM pg_database WHERE datname='$db'" | grep -q 1; then
                createdb --host="$sockets" --port="$POSTGRES_PORT" --username=postgres "$db"
                echo "created database '$db'"
              fi
            done
            echo "postgres ready on 127.0.0.1:$POSTGRES_PORT (databases ensured: $dbs)"
          '';
        };
      in
      {
        apps = {
          default = { type = "app"; program = "${runConcierge}/bin/run-concierge"; meta.description = "the runner: auth, directory, notification and log modules in-process; migrates on boot; ensures the shared postgres and redis first"; };
          concierge = { type = "app"; program = "${runConcierge}/bin/run-concierge"; meta.description = "same as the default"; };
          db = { type = "app"; program = "${runPostgres}/bin/run-postgres"; meta.description = "ensure the shared ev_invest Postgres is up, with this repo's `concierge` database"; };
          redis = { type = "app"; program = "${runRedis}/bin/run-redis"; meta.description = "ensure the shared ev_invest Redis is up"; };
          publish = v_flakes.utils.publish pkgs;
          help = v_flakes.utils.help { inherit pkgs self system; };
        };

        packages = {
          default = conciergeBin;
          concierge = conciergeBin;
        } // pkgs.lib.optionalAttrs hasWeb { web = webMfe; } // containerStd.packages;

        containers = containerStd.containers;

        inherit checks;

        devShells.default =
          with pkgs;
          mkShell {
            shellHook = pre-commit-check.shellHook + combined.shellHook;

            packages = [
              openssl
              pkg-config
              protobuf
              # wrapped clang (knows glibc's crt paths) — cargo config uses linker=clang;
              # NOT clang-tools, which ships an unwrapped clang that shadows the wrapper
              clang
              rust
              mold
              postgresql
              redis
              treefmt
              nixpkgs-fmt
            ] ++ pre-commit-check.enabledPackages ++ combined.enabledPackages;

            env.RUST_BACKTRACE = 1;
            env.RUST_LIB_BACKTRACE = 0;
            env.PROTOC = "${pkgs.protobuf}/bin/protoc";
            env.DYLD_FALLBACK_LIBRARY_PATH = "${rust}/lib";
          };
      }
    );
}
