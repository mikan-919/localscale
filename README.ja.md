<div align="center">
  <img src="assets/logo.svg" width="72" height="72" alt="localscale logo">
  <h1>localscale</h1>
  <p><strong>Conflict-free multi-agent workspace governance, symbol-level CAS &amp; Tailscale OAuth 2.1 MCP server in zero-dependency Rust</strong></p>

  <p>
    <a href="https://github.com/mikan-919/localscale/actions/workflows/ci.yml">
      <img src="https://github.com/mikan-919/localscale/actions/workflows/ci.yml/badge.svg" alt="CI">
    </a>
    <a href="https://github.com/mikan-919/localscale/actions/workflows/release.yml">
      <img src="https://github.com/mikan-919/localscale/actions/workflows/release.yml/badge.svg" alt="Release">
    </a>
    <a href="https://github.com/mikan-919/localscale/releases/latest">
      <img src="https://img.shields.io/github/v/release/mikan-919/localscale?color=2563eb&label=release" alt="Latest Release">
    </a>
    <img src="https://img.shields.io/badge/dependencies-0-38bdf8" alt="Zero Dependencies">
    <img src="https://img.shields.io/badge/unsafe-forbid-10b981" alt="Forbid Unsafe">
    <img src="https://img.shields.io/badge/rust-2024%20edition-f97316" alt="Rust 2024">
  </p>

  <p><a href="README.md">English</a> · <strong>日本語</strong></p>
</div>

外部クレート依存ゼロ（`Cargo.toml` の `[dependencies]` が空、`#![forbid(unsafe_code)]` 強制の純粋な Rust 標準ライブラリのみ）で構築された、**複数 AI エージェント／並列サブエージェントの衝突防止・統治（Governance）基盤 兼 デュアルトランスポート（`--stdio` / Tailscale OAuth 2.1 HTTP）MCP サーバー＆CLI** です。

単体のコーディングアシスタントから **3〜16 並列のエージェント群（Agent Swarms）** へ移行すると、従来のファイル単位 MCP サーバーや素のシェル実行では「同一ファイル内の無言の上書き」「ビルドディレクトリや `cargo` ロックの競合」「単一ローカル GPU の同時起動 OOM」「何往復もの全文読取によるコンテキスト浪費」が直ちに発生します。

`localscale` は単一の静的バイナリ1つで、ローカル IDE エージェント（Claude Code / Gemini CLI / Codex / Cursor 等の `--stdio`）とクラウドエージェント（Tailscale Funnel/Serve + OAuth 2.1 Streamable HTTP）の双方を同一の所有権リース・シンボル単位 CAS・ウォームクリーンルーム検証・単一 GPU FIFO キューの上で安全に協調動作させます。

## 主な特徴

- **階層スコープ排他所有権リース & Fencing Token (`claim_scope`, `--require-lease`)**: ディレクトリ（`src/auth/`）・ファイル（`src/tx.rs`）・**同一ファイル内シンボル**（`src/tx.rs::apply_transaction`）単位での排他リース予約、親オーケストレータから並列サブエージェントへの `parent_token` 子リース分割委譲（Subdivide）、および遅延・失効エージェントによる古い上書きを原理的に拒否する Capability Fencing Token を提供。
- **同一ファイル並列シンボル CAS & 故障隔離クリーンルーム (`apply_transaction`)**: ファイル全体の SHA 競合を起こさず同一ファイル内の別関数を並列更新できるシンボル単位 CAS（`expected_symbol_sha256`）、純テキスト Blitz パッチ（`@replace` / `@insert_after` / `@insert_before` / `@new_file`）、実ツリーを汚さない `/dev/shm` ハードリンク **永続ウォームクリーンルーム検証**（ゼロ依存クレート向けロックフリー `fast_rmeta`・128-bit Rust 意味トークンキャッシュ・最大32候補一括 `verify_mux_candidates`）、および壊れたサブエージェントの変更だけをコンパイラ診断行から自動隔離して健全な変更のみを昇格させる **`partial_promote`** を搭載。
- **1-RTT マルチツール合成 (`code_mode`) & 9言語対応 `LSI1` Repo-Map**: Gas 制限付きインプロセス JS サブセット VM（`await tools.<name>(...)`）と宣言的 JSON パイプライン（`${step_id.field}`）により、`--no-exec`・`--ro-root`・`claim_scope` ガードを100%強制したまま多段ツール連鎖を 1 RTT に圧縮。さらに永続インクリメンタル索引（`LSI1` + Slice-by-8 CRC-32）による中心性ランク付き `budget_tokens` Repo-Map（`outline_symbols`）、コメント除外済み 1〜2 hop 影響解析（`impact_check`）、シェル不要 Git 検査（`git_inspect`）、および Prefix-Cache-Safe な **Epistemic Push-MTP**（`pack_context` + 25 KB 検疫ビットマスク DFA）を内蔵。
- **単一 GPU 決定論的 FIFO キュー & 再起動耐性デタッチタスク (`run_command`, `collect_task`, `GET /gpu`)**: `gpu_budget_secs` により単一 GPU 上の学習・ベンチマークを FIFO 直列化しつつ CPU タスク（`gpu_budget_secs: 0`）は並列実行。バックグラウンド出力は `~/.local/state/localscale/tasks/`（`0600`）へ永続化され、`localscale` 再起動時も `SIGHUP` / `SIGPIPE` でジョブを落とさず追跡を継続できます。
- **ゼロワークツリー Git オブジェクト空間ステージング & Deferred Oracle Slots (`git_space`, `localscale space`)**: 作業ツリーや `.git/index` を一切書き換えずに一時 `GIT_INDEX_FILE` と `refs/localscale/space/waves/<wave_id>` 上で並列サブエージェントの変更をダイレクトに `.git/objects` へステージし、N-way `git merge-tree --write-tree` とエフェメラルクリーンルーム検証を経て `git update-ref` で原子的に HEAD へ昇格。さらに定数時間 Fencing Token 検証付きの遅延オラクルスロット（`register_oracle` / `bind_oracle` / `abort_oracle` / `list_oracles`）により、`@@LS_ORACLE:<name>@@` プレースホルダがすべて解決されるまで `integrate` を Fail-Closed でブロックします。
- **事前 `What-If` 仮説検証・`i128` 差分制約 `UNSAT` ゲート & バグ骨格ハッシュ検疫 (`unsat.rs`, `mtp.rs`, `/mtp/*.bin`)**: `impact_check` および `apply_transaction` 実行時に、ソース内の定数と `what_if` 仮説・`invariants`（区間 `X in LO..=HI` および 2 変数差分 `HEAD + 8 <= TAIL`）を Bellman-Ford 負閉路検出＋削除法 Minimal Unsatisfiable Core (MUS) で検証し、矛盾時はディスク書き込みや `rustc` 起動の前に即時拒否。また、コンパイル失敗ハンクから位置 ID 正規化骨格ハッシュ（変数リネーム不変）を抽出して `Q16.16` 指数減衰（半減期 16 エポック）で Push-MTP 候補を抑制し、ローカルデコーダ向けにゼロ JSON バイナリフレーム（`GET /mtp/bitmask.bin` `LSMK` 25,024 B / `POST /mtp/graft.bin` `LSGF`）およびコードベース構造 Web UI（`GET /anatomy`）を提供します。
- **ゼロ依存・`#![forbid(unsafe_code)]`・デュアルトランスポート（約 56.6K 行・134 テスト）**: HTTP/1.1 Keep-Alive・Streamable HTTP SSE・JSON・SHA-256・PKCE S256・OAuth 2.1（RFC 9728 / 8414 / 7591 / 8707）・Tailscale Funnel/Serve 自動管理・`--stdio` MCP・直叩き CLI をすべて安全な `std` のみで実装（Linux x86_64/ARM64・macOS Intel/Apple Silicon・Windows x86_64 の 5 ターゲットビルド済バイナリ配布対応）。

## クイックスタート

### インストール

```bash
# ワンライナーインストール（デフォルト: ~/.local/bin/localscale）
curl -fsSL https://raw.githubusercontent.com/mikan-919/localscale/main/install.sh | sh

# Cargo (crates.io)
cargo install localscale

# Nix Flake
nix build
```

### 1. ローカル MCP / CLI として使う（Claude Code / Gemini CLI / Codex / Cursor）

```bash
# .mcp.json / .gemini/settings.json の非破壊セットアップ + AGENTS.md / CLAUDE.md 生成
localscale setup ~/projects

# stdio MCP サーバーとして直接起動（改行 JSON-RPC & LSP Content-Length 自動判別）
localscale --stdio --root ~/projects --require-lease
```

### 2. クラウドエージェント向けに公開する（Tailscale Funnel + OAuth 2.1 自動構成）

```bash
# カレントディレクトリをワークスペースとして起動（引数・設定ファイル不要）
localscale
```

```text
[localscale v0.7.7] listening on http://127.0.0.1:8787/mcp
  mcp endpoint   : https://<machine>.<tailnet>.ts.net/mcp
  tailscale      : funnel (managed foreground; Ctrl-C stops both)
  workspace root : /path/to/workspace (read-write)
  oauth 2.1      : enabled (RFC 9728 / RFC 8414 / RFC 7591 / PKCE S256)
  passphrase     : <32-hex-chars> (generated & saved to ~/.local/state/localscale/secret)
  oauth state    : ~/.local/state/localscale/oauth_state.json (restored 0 client(s), 0 access, 0 refresh token(s))
  task state     : ~/.local/state/localscale/tasks (restored 0 task(s), 0 running; detached on exit)
```

1. MCP クライアント（Gemini 等）に `https://<machine>.<tailnet>.ts.net/mcp` を登録します。
2. OAuth 承認画面が開いたら、パスフレーズ（`cat ~/.local/state/localscale/secret`）を入力して **Approve** を押すと接続完了です。

### よくある起動パターン & 直叩き CLI

```bash
# Tailnet 内限定で公開（インターネットへ出さない）
localscale --root ~/projects --tailscale serve

# シェル実行を禁止し、リース必須＋一部ディレクトリを読み取り専用保護して公開
localscale --root app=~/projects/app --ro-root ref=~/projects/reference --no-exec --require-lease

# デーモン不要の直叩き CLI（Repo-Map / コンテキスト抽出 / 影響解析 / Blitz クリーンルーム適用 / Push-MTP）
localscale outline --root ~/projects --budget 1500
localscale pack --root ~/projects "src/lib.rs::run_from_env::エントリ確認" --budget 2000
localscale impact --root ~/projects src/mcp.rs::dispatch_json_rpc_payload_with_hub --invariant "MAX_TX_OPERATIONS <= 64" --what-if "MAX_TX_OPERATIONS == 32"
localscale tx --root ~/projects --patch changes.blitz --cleanroom --fast-rmeta --invariant "RING_BYTES in 64..=4096"
localscale space --root ~/projects status
localscale anatomy --root ~/projects --json
localscale draft --root ~/projects --prefix "pub fn process_pay" --json
localscale graft --root ~/projects --prefix "pub fn " --mtp "run,(:0.90" --json
localscale dfa-mask --root ~/projects --json
```

## CLI オプション・環境変数

| オプション | 環境変数 | デフォルト | 説明 |
| --- | --- | --- | --- |
| `--bind <ADDR>` | - | `127.0.0.1:8787` | ローカル待受アドレス |
| `--root <[NAME=]DIR>` | - | カレントディレクトリ | 読み書き可能なワークスペースマウント（複数指定可） |
| `--ro-root <[NAME=]DIR>` | - | なし | 読み取り専用のワークスペース／サブディレクトリマウント（複数指定可） |
| `--read-only` | - | `false` | すべてのマウントを読み取り専用にする |
| `--tailscale <MODE>` | `LOCALSCALE_TAILSCALE` | `funnel` | Tailscale モード（`funnel` / `serve` / `off`） |
| `--tailscale-https-port <N>` | - | `443` | Tailscale 側の外部 HTTPS ポート |
| `--tailscale-bg` | - | `false` | `--bg` 付きで起動し、終了後も公開を維持 |
| `--tailscale-bin <PATH>` | `LOCALSCALE_TAILSCALE_BIN` | `tailscale` | `tailscale` CLI のパス |
| `--public-url <URL>` | `LOCALSCALE_PUBLIC_URL` / `MCP_PUBLIC_URL` | 自動検出 | 公開ベース URL を明示指定 |
| `--secret <PASS>` | `LOCALSCALE_SECRET` / `MCP_AUTH_SECRET` | 自動生成・保存 | OAuth 承認画面のパスフレーズ |
| `--state-dir <DIR>` | `LOCALSCALE_STATE_DIR` | `~/.local/state/localscale` | `secret` / `oauth_state.json` / `ownership.json` / `tasks/` の保存先 |
| `--ephemeral` | - | `false` | 永続化を無効化（完全インメモリ・終了時タスク停止） |
| `--kill-tasks-on-exit` | - | `false` | 永続モードでもサーバー終了時に実行中バックグラウンドタスクを停止 |
| `--allow-static-bearer` | - | `false` | `--secret` を直接 Bearer トークンとして許可 |
| `--allow-ts-user <LOGIN>` | - | なし | `Tailscale-User-Login` ヘッダによるユーザー制限（複数指定可） |
| `--timeout <SECS>` | - | `30` | `run_command` のデフォルトタイムアウト秒数 |
| `--max-timeout <SECS>` | - | `120` | `run_command` の最大タイムアウト秒数 |
| `--no-exec` | - | `false` | `run_command` ツールを無効化 |
| `--instructions-file <PATH>` | `LOCALSCALE_INSTRUCTIONS_FILE` | `~/.config/localscale/AGENTS.md`（存在時） | グローバル `AGENTS.md` 指示ファイルの明示指定 |
| `--no-instructions-file` | - | `false` | グローバル `~/.config/localscale/AGENTS.md` の自動読込を無効化（`--ephemeral` 時は暗黙で無効） |
| `--stdio` | - | `false` | Tailscale / TCP 待受を起動せず標準入出力（改行 JSON-RPC & `Content-Length` 自動判別）で MCP サーバーを実行 |
| `--require-lease` | `LOCALSCALE_REQUIRE_LEASE` | `false` | すべての書き込み・編集・移動・削除・トランザクションで事前の `claim_scope` リース取得と `lease_token` 提示を必須化 |
| `-V`, `--version` | - | - | バージョン情報を表示して終了 |

## 提供する MCP ツール (全20ツール)

| ツール名 | 説明 |
| --- | --- |
| `get_instructions` | ホスト共通（`~/.config/localscale/AGENTS.md`）・ワークスペース（`./.config/localscale/AGENTS.md`）・プロジェクト（`path` 指定時の `AGENTS.md` / `CLAUDE.md`）の階層化運用規約、実行モード、および他スレッド／サブエージェントが保持中のアクティブ所有権リース（`Active Scope Leases`）を 1 RTT でホットリロード取得（`--no-exec` / `--read-only` 対応） |
| `claim_scope` | 複数スレッド・並列サブエージェント用の階層型スコープ排他所有権リース＆Fencing Token 管理（ディレクトリ `dir/`・ファイル `src/a.rs`・同一ファイル内シンボル `src/a.rs::fn_name` の排他予約、`parent_token` による子リース分割委譲、`renew` / `release` / `list` / `force_break`、`ownership.json` 永続化） |
| `outline_symbols` | 9言語対応（Rust / CUDA / C++ / TypeScript / Python / Go / Markdown / TOML / JSON / YAML）のシンボル＆行番号・`[sym_sha]` 抽出、および `budget_tokens` 指定時の中心性ランク付きワークスペース Repo-Map 自動縮退 |
| `pack_context` | `targets` または `target_specs`（`<path>[::<symbol>][::<instruction>]`）と `budget_tokens` により、複数シンボルのコード本文（`sym_sha256` 付き）＋`use`/`import`＋兄弟シグネチャ＋コメント除外済み 1-hop 呼び出し箇所を 1 RTT 抽出。末尾に Prefix-Cache-Safe な **Epistemic Push-MTP**・先読み木接ぎ木（`mtp_branches`）・25 KB 検疫ビットマスク DFA（`include_dfa_mask`）を統合 |
| `impact_check` | 永続インクリメンタル索引（`LSI1` + Slice-by-8 CRC-32）とコメント／文字列リテラル除外スキャナによる偽陽性ゼロの 1〜2 hop 影響範囲（Blast-Radius）解析に加え、`what_if` 仮説定数置換および `i128` 区間・差分論理 `invariants` の Bellman-Ford 検証＆極小矛盾コア（MUS）抽出を実行 |
| `git_inspect` | シェル不要（`--no-exec`・読み取り専用マウント対応）の構造化 Git インスペクタ（`brief` / `diff` / `log` / シンボル名自動解決付き `symbol_history` (`git log -L`) / `blame`） |
| `git_space` | 作業ツリー無変更で `.git/objects` と `refs/localscale/space/waves/<wave_id>` 上に並列エージェントの編集をステージし、N-way `git merge-tree --write-tree`・クリーンルーム検証・定数時間 Fencing Token 付き **Deferred Oracle Slots**（`register_oracle` / `bind_oracle` / `abort_oracle` / `list_oracles`）の Fail-Closed 解決ゲートを経て HEAD へ昇格（`status` / `stage` / `list` / `integrate` / `abort`） |
| `apply_transaction` | パス単位ロック・事前 `invariants` 差分論理 `UNSAT` ゲート・シンボル単位 CAS（`expected_symbol_sha256`）・`replace_symbol` / `insert_after_symbol` / `insert_before_symbol`・純テキスト Blitz `patch_text`・永続ウォーム差分クリーンルーム（`isolation: "cleanroom"`）・`fast_rmeta`・複数候補一括検証 `verify_mux_candidates`・故障隔離 `partial_promote`・失敗時 `MicroRepairPacket` を備えた 1 RTT 原子的トランザクションエンジン |
| `code_mode` | ゼロ依存インプロセス JS サブセット VM（`code`、`await tools.<name>(args)`・Gas/出力上限付き）または宣言的 JSON パイプライン（`steps`、`${step_id.field}` 展開）による 1 RTT マルチツール合成（`--no-exec`・`--ro-root`・`claim_scope` 所有権ガードを全内部呼び出しに強制） |
| `list_dir` | ディレクトリ内のファイル・ディレクトリ一覧を取得 |
| `read_file` | UTF-8 テキスト・マルチモーダル画像（PNG/JPEG/GIF/WebP）・最大16パス一括読取（`offset_line` / `limit_lines` / `with_line_numbers` / ストリーミング部分読取対応） |
| `find_files` | グロブ対応の再帰ファイル検索（`rg` 優先＋内蔵フォールバック、`.git` / `target` / `node_modules` 等を自動除外） |
| `search_text` | UTF-8 ファイル横断テキスト検索（`rg` 優先＋内蔵フォールバック、`glob` / `case_sensitive` / `regex` / `include_hidden` / `context_lines` / バイナリ自動スキップ） |
| `write_file` | ファイルの作成・上書き（親ディレクトリ自動作成・`expected_sha256` CAS・`lease_token` 対応） |
| `edit_file` | 一意一致・全置換・行範囲置換または `edits` 配列による複数箇所アトミック編集（`expected_sha256` CAS・`lease_token`・`dry_run: true` Unified Diff 対応） |
| `move_path` | ワークスペース内でのファイル・ディレクトリの移動・リネーム（`overwrite` / `create_dirs` / `lease_token` 対応） |
| `delete_path` | ファイル・ディレクトリ削除（symlink はリンク本体のみ安全に削除、`lease_token` 対応） |
| `run_command` | ワークスペース内でのコマンド実行（同期タイムアウト実行／`background: true` 非同期起動、`gpu_budget_secs` による単一 GPU FIFO 直列化、`--no-exec` で無効化可） |
| `collect_task` | バックグラウンドタスクの状態・GPU キュー位置・予算進捗・`stop_reason` 確認および出力回収（`tail_lines`・`wait_secs`・省略時のワークスペース＋GPU＋全タスク一括ブリーフィング対応） |
| `stop_task` | 実行中または GPU キュー待機中のタスクをプロセスグループ単位で停止（任意の `reason` を履歴へ記録） |

## 状態永続化とセキュリティ

- **パーミッション**: 状態ディレクトリは `0700`、状態ファイル（`secret`, `oauth_state.json`, `ownership.json`, `tasks/*`）は `0600` で一時ファイル経由の原子的リネーム書き込みを行います。
- **認証保護**: OAuth 承認フォームは単回使用の CSRF トークンを検証し、クライアントバケット別（Loopback プロキシ経由時は `Tailscale-User-Login` / `X-Forwarded-For`、直接接続時は接続元 IP、256 LRU バケット）でパスフレーズ連続失敗（5回〜）に対する指数バックオフロックアウト（30s〜300s / HTTP `429`）が発動します。
- **DoS 緩和**: 最大同時接続数（64）、DCR クライアント登録数（128）、保留中コード/CSRF トークン数（各 256）に上限を設けています。
- **監査ログ**: ツール実行・OAuth 操作・所有権リース操作・認証拒否・レート制限を `[YYYY-MM-DDTHH:MM:SSZ] [audit]` / `[security]` 形式で標準エラー出力へ記録します（シークレット・トークン本体は記録しません）。

## モジュール構成 (`src/`)

- `main.rs` / `lib.rs`: バイナリ・ライブラリ分離エントリポイント（`#![forbid(unsafe_code)]`）・HTTP ルーティング・統合テスト
- `cli.rs`: `stdio` MCP トランスポート（改行 JSON-RPC & `Content-Length` 自動判別）・直叩き CLI（`setup` / `outline` / `pack` / `impact` / `tx` / `space` / `anatomy` / `draft` / `graft` / `dfa-mask`）
- `anatomy.rs` / `anatomy_ui.rs`: モジュール結合度・肥大化・循環依存・リース／検疫オーバーレイを備えたゼロ依存 Web UI（`GET /anatomy`, `/api/anatomy/*`）
- `git_space.rs`: ゼロワークツリー Git オブジェクトステージング・N-way `merge-tree` 統合・Fencing Token 付き Deferred Oracle Slots（`git_space`）
- `unsat.rs`: 厳密 `i128` 定数式評価・区間＋2変数差分論理 Bellman-Ford ソルバ・削除法極小矛盾コア（MUS）抽出エンジン
- `config.rs`: CLI 引数解析・定数・シークレット永続化
- `tailscale.rs`: `tailscale status --json` 解析・子プロセス管理・安全なクロスプラットフォームプロセス終了処理
- `oauth.rs`: OAuth 2.1 エンドポイント・CSRF・レート制限・トークン永続化
- `http.rs`: HTTP/1.1 パーサ（chunked 対応）・レスポンス生成・Host 検証・同時接続制御
- `mcp.rs`: JSON-RPC 2.0 ディスパッチャ・MCP ツール定義・Turn-0 `instructions`
- `instructions.rs`: 階層化 `AGENTS.md` 解決・重複排除・ホットリロード・`get_instructions` ツール実装
- `ownership.rs`: 階層型スコープ排他所有権リース・Capability Fencing Token・`claim_scope` ツール実装
- `index.rs`: 永続インクリメンタル索引（`LSI1` + Slice-by-8 CRC-32）・コメント／文字列除外識別子スキャナ・`budget_tokens` Repo-Map・Go / Markdown / TOML / JSON / YAML シンボルスキャナ
- `symbols.rs`: 9言語パーサレスシンボル・行範囲・`[sym_sha]` スキャナ（`outline_symbols`）
- `pack.rs`: `target_specs`・`budget_tokens`・Epistemic Push-MTP 末尾注入対応の高密度コンテキスト抽出（`pack_context`）
- `mtp.rs`: クラウド貫通型 Epistemic Push-MTP エンジン（`LSM1` 永続逆文脈 Suffix 索引・サブワード境界ヒーリング・双時間／検疫 `ValidityOracle`・位置 ID 正規化バグ骨格ハッシュ検疫＆`Q16.16` 指数減衰・日英 Override-Intent `G4` 安全ゲート・Prefix-Cache-Safe 末尾フレーム）
- `mtp_graft.rs`: 先読み木接ぎ木（最大128ノード `GraftedDraftTree` & 128-bit Causal Mask）・`.bvocab` バイナリ語彙ブリッジ・25,000 B（20万語彙）検疫ビットマスク DFA・ゼロ JSON バイナリ HTTP IPC（`GET /mtp/bitmask.bin` `LSMK` / `POST /mtp/graft.bin` `LSGF`）
- `impact.rs`: `LSI1` インデックス連携 1〜2 hop シンボル影響範囲解析（`impact_check`）
- `git.rs`: シェル不要の読み取り専用構造化 Git インスペクタ（`git_inspect`）
- `tx.rs` / `tx_engine.rs`: パス単位ロック・`expected_symbol_sha256`・自動インデント・Blitz `patch_text`・原子的書き込み・Unified Diff・永続ウォーム差分クリーンルーム・128-bit Rust 意味トークン検証キャッシュ・`verify_mux_candidates`・故障隔離 `partial_promote`・`MicroRepairPacket` エンジン（`apply_transaction`）
- `codemode.rs`: Gas 制限付きインプロセス JS サブセット VM・宣言的 `steps` パイプラインエンジン（`code_mode`）
- `gpu.rs`: 単一 GPU テレメトリ取得・予算タイムライン・`/gpu` ダッシュボード
- `tools.rs`: パスサンドボックス・ファイル操作・ネイティブ検索・同期コマンド実行
- `tasks.rs`: バックグラウンドタスク永続化・単一 GPU FIFO キュー・差分出力バッファ・停止管理
- `logging.rs`: 監査ログ・セキュリティログ・引数要約
- `json.rs`: ゼロ依存 RFC 8259 JSON パーサ＆シリアライザ
- `crypto.rs`: ゼロ依存 SHA-256 / PKCE S256 / Base64 / CSPRNG / URL・HTML エスケープ

## テスト

```bash
cargo test
```

## 謝辞・着想元 (Acknowledgments)

Localscale の一部の設計は以下の先行プロジェクト・公開記事のアイデアに着想を得ています。いずれも公開仕様・概念をもとに Localscale のライセンス（`MIT OR Apache-2.0`）下でゼロから独自にクリーンルーム実装したものであり、外部プロジェクトのソースコードは含まれていません。

- [deshihito/Lunasense](https://github.com/deshihito/Lunasense) / [Babelea](https://github.com/Babelea/Babelea): 同一ファイル並列シンボル合成・ウォームクリーンルーム検証・Epistemic Push-MTP および先読み木接ぎ木の概念設計
- Cloudflare "Code Mode": 複数 MCP ツール呼び出しを単一サンドボックス実行へ圧縮する 1-RTT ツール合成パターン

## ライセンス

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
