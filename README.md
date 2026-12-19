<div align="center">
  <img src="assets/logo.svg" width="72" height="72" alt="localscale logo">
  <h1>localscale</h1>
  <p>Zero-dependency Rust MCP server with built-in Tailscale &amp; OAuth 2.1</p>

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
    <img src="https://img.shields.io/badge/rust-2024%20edition-f97316" alt="Rust 2024">
  </p>
</div>

外部クレートを一切使わず（Rust 標準ライブラリのみ）、**単一コマンドでローカルのワークスペースをクラウドエージェント（Gemini 等）へ安全に公開できる** OAuth 2.1 対応 Streamable HTTP MCP サーバーです。

起動時に `tailscale funnel`（または `tailscale serve`）を自動で立ち上げ、終了時（`Ctrl-C` / `SIGTERM`）にクリーンに停止します。シークレットと OAuth トークンも自動で永続化されるため、設定ファイルや環境変数なしでそのまま使い始められます。

## 主な特徴

- **ゼロ依存・単一静的バイナリ**: `Cargo.toml` の外部依存はゼロ。HTTP/1.1・JSON・SHA-256・PKCE S256・OAuth 2.1 をすべて `std` のみで実装。
- **Tailscale 内蔵ライフサイクル管理**: `tailscale status --json` から MagicDNS ホスト名を自動検出し、`tailscale funnel` / `serve` をフォアグラウンド子プロセスとして管理。終了時に公開ルートも自動で閉じます。
- **OAuth 2.1 自己完結実装**: RFC 9728（Protected Resource Metadata）、RFC 8414（Authorization Server Metadata）、RFC 7591（Dynamic Client Registration）、PKCE S256、RFC 8707（Resource Indicators）に対応。
- **Streamable HTTP SSE & キャンセル対応**: `Mcp-Session-Id` セッション管理、`GET /mcp` / `POST /mcp` の `Transfer-Encoding: chunked` リアルタイム SSE ストリーミング（`_meta.progressToken` による `notifications/progress` 進捗通知）、`DELETE /mcp` セッション終了、`notifications/cancelled` による実行中リクエスト・サブプロセスツリー即時キャンセルに対応。
- **再起動耐性 & デタッチタスク永続化**: 初回起動時に 128-bit パスフレーズを自動生成して `~/.local/state/localscale/secret`（`0600`）へ保存。OAuth 状態（`oauth_state.json`）に加えて `run_command(background=true)` のタスク出力と PID/終了コードも `~/.local/state/localscale/tasks/`（`0600`）へファイルバック永続化されるため、長時間ジョブを走らせたまま Localscale を再起動しても `SIGPIPE` / `SIGHUP` で落ちずそのまま `collect_task` / `stop_task` を継続できます。
- **複数ルート & 読み取り専用マウント**: `--root <[NAME=]DIR>` と `--ro-root <[NAME=]DIR>` を複数組み合わせて仮想マルチルート公開や、単一ルート配下の特定サブディレクトリだけの読み取り専用保護が可能。
- **堅牢なセキュリティ & 監査ログ**: CSRF ワンタイムトークン、パスフレーズ試行の指数バックオフロックアウト、同時接続数上限、ワークスペース外へのパス脱出・symlink 誤削除防止、プロセスグループ単位のコマンドタイムアウト強制終了、UTC タイムスタンプ付き監査ログを搭載。
- **ネイティブ検索ツール**: `find_files` / `search_text` を内蔵し、`--no-exec` 運用でも高速にコード探索が可能。

## クイックスタート

### ワンライナーインストール

```bash
curl -fsSL https://raw.githubusercontent.com/mikan-919/localscale/main/install.sh | sh
```

デフォルトでは `~/.local/bin/localscale` にインストールされます（`LOCALSCALE_INSTALL_DIR` または `--dir <DIR>` で変更可）。

### Cargo

```bash
cargo install localscale
```

### 手動ビルド

```bash
# Cargo
cargo build --release

# Nix Flake
nix build
```

### 起動（引数・環境変数なし）

```bash
# カレントディレクトリをワークスペースとして起動（Tailscale Funnel + パスフレーズ自動生成）
./target/release/localscale
```

起動するとコンソールに MCP エンドポイント URL と（初回のみ）自動生成されたパスフレーズが表示されます。

```text
[localscale v0.5.0] listening on http://127.0.0.1:8787/mcp
  mcp endpoint   : https://<machine>.<tailnet>.ts.net/mcp
  tailscale      : funnel (managed foreground; Ctrl-C stops both)
  workspace root : /path/to/workspace (read-write)
  oauth 2.1      : enabled (RFC 9728 / RFC 8414 / RFC 7591 / PKCE S256)
  passphrase     : <32-hex-chars> (generated & saved to ~/.local/state/localscale/secret)
  oauth state    : ~/.local/state/localscale/oauth_state.json (restored 0 client(s), 0 access, 0 refresh token(s))
  task state     : ~/.local/state/localscale/tasks (restored 0 task(s), 0 running; detached on exit)
```

1. MCP クライアント（Gemini 等）に `https://<machine>.<tailnet>.ts.net/mcp` を登録します。
2. OAuth 承認画面が開いたら、パスフレーズを入力して **Approve** を押すと接続完了です。
   - 2回目以降の起動でパスフレーズを確認したい場合は `cat ~/.local/state/localscale/secret` で確認できます。

### よくある起動パターン

```bash
# 公開ディレクトリを明示指定
localscale --root ~/projects

# Tailnet 内限定で公開（インターネットへ出さない）
localscale --root ~/projects --tailscale serve

# シェル実行を禁止し、ファイル読み書き・検索のみ許可
localscale --root ~/projects --no-exec

# 複数リポジトリを書き込み可・読み取り専用に分けてマウント
localscale --root app=~/projects/app --ro-root ref=~/projects/reference

# 親ディレクトリを公開しつつ特定のサブディレクトリだけ読み取り専用に保護
localscale --root ~/projects --ro-root ~/projects/production-data

# Tailscale を手動管理 / ローカル検証のみ
localscale --root ~/projects --tailscale off

# 状態をディスクに保存しないインメモリ実行
localscale --ephemeral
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
| `--state-dir <DIR>` | `LOCALSCALE_STATE_DIR` | `~/.local/state/localscale` | `secret` / `oauth_state.json` / `tasks/` の保存先 |
| `--ephemeral` | - | `false` | 永続化を無効化（完全インメモリ・終了時タスク停止） |
| `--kill-tasks-on-exit` | - | `false` | 永続モードでもサーバー終了時に実行中バックグラウンドタスクを停止 |
| `--allow-static-bearer` | - | `false` | `--secret` を直接 Bearer トークンとして許可 |
| `--allow-ts-user <LOGIN>` | - | なし | `Tailscale-User-Login` ヘッダによるユーザー制限（複数指定可） |
| `--timeout <SECS>` | - | `30` | `run_command` のデフォルトタイムアウト秒数 |
| `--max-timeout <SECS>` | - | `120` | `run_command` の最大タイムアウト秒数 |
| `--no-exec` | - | `false` | `run_command` ツールを無効化 |
| `-V`, `--version` | - | - | バージョン情報を表示して終了 |

## 提供する MCP ツール

| ツール名 | 説明 |
| --- | --- |
| `list_dir` | ディレクトリ内のファイル・ディレクトリ一覧を取得 |
| `read_file` | UTF-8 テキストの読み取り（`offset_line` / `limit_lines` / `with_line_numbers` 対応、1 MiB 超ファイルのストリーミング部分読取対応） |
| `find_files` | グロブ対応の再帰ファイル検索（`rg` 優先＋内蔵フォールバック、`.git` / `target` / `node_modules` 等を自動除外） |
| `search_text` | UTF-8 ファイル横断テキスト検索（`rg` 優先＋内蔵フォールバック、`glob` / `case_sensitive` / `regex` / `include_hidden` / `context_lines` / バイナリ自動スキップ） |
| `outline_symbols` | ファイル・ディレクトリの高速シンボル＆行番号・`sha256` マップ抽出（Rust / CUDA / C++ / TypeScript / Python 対応、最大16パス一括指定可） |
| `pack_context` | 複数ファイル・複数シンボルのコード本文＋ファイル先頭 `use`/`import`＋同一ファイル内の型・兄弟シグネチャ＋1-hop 呼び出し箇所を 1 RTT で高密度抽出 |
| `write_file` | ファイルの作成・上書き（親ディレクトリ自動作成・`expected_sha256` CAS ガード対応） |
| `edit_file` | 一意一致・全置換・行範囲置換または `edits` 配列による複数箇所アトミック編集（`expected_sha256` CAS ガード対応） |
| `move_path` | ワークスペース内でのファイル・ディレクトリの移動・リネーム（`overwrite` / `create_dirs` 対応） |
| `delete_path` | ファイル・ディレクトリ削除（symlink はリンク本体のみ安全に削除） |
| `apply_transaction` | 複数ファイル編集および同一ファイル並列シンボル置換（`replace_symbol`）の 1 RTT 原子的適用（`verify_command` 検証・失敗時自動ロールバック・`partial_promote` による故障シンボル隔離＆部分昇格対応） |
| `run_command` | ワークスペース内でのコマンド実行（同期タイムアウト実行／`background: true` で非同期起動、`--no-exec` で無効化可） |
| `collect_task` | バックグラウンドタスクの状態確認・出力回収（`wait_secs` 待機・UTF-8 境界保護付き増分オフセット読取・省略で一覧表示） |
| `stop_task` | 実行中のバックグラウンドタスクをプロセスグループ単位で停止 |

## 状態永続化とセキュリティ

- **パーミッション**: 状態ディレクトリは `0700`、状態ファイル（`secret`, `oauth_state.json`）は `0600` で一時ファイル経由の原子的リネーム書き込みを行います。
- **認証保護**: OAuth 承認フォームは単回使用の CSRF トークンを検証し、パスフレーズの連続失敗（5回〜）で指数バックオフのロックアウト（30s〜300s / HTTP `429`）が発動します。
- **DoS 緩和**: 最大同時接続数（64）、DCR クライアント登録数（128）、保留中コード/CSRF トークン数（各 256）に上限を設けています。
- **監査ログ**: ツール実行・OAuth 操作・認証拒否・レート制限を `[YYYY-MM-DDTHH:MM:SSZ] [audit]` / `[security]` 形式で標準エラー出力へ記録します（シークレット・トークン本体は記録しません）。

## モジュール構成 (`src/`)

- `main.rs`: エントリポイント・HTTP ルーティング・ユニットテスト
- `config.rs`: CLI 引数解析・定数・シークレット永続化
- `tailscale.rs`: `tailscale status --json` 解析・子プロセス管理・シグナル処理
- `oauth.rs`: OAuth 2.1 エンドポイント・CSRF・レート制限・トークン永続化
- `http.rs`: HTTP/1.1 パーサ（chunked 対応）・レスポンス生成・Host 検証・同時接続制御
- `mcp.rs`: JSON-RPC 2.0 ディスパッチャ・MCP ツール定義
- `tools.rs`: パスサンドボックス・ファイル操作・ネイティブ検索・同期コマンド実行
- `tasks.rs`: バックグラウンドタスク管理・差分出力バッファ・停止・シャットダウン時一括終了
- `logging.rs`: 監査ログ・セキュリティログ・引数要約
- `json.rs`: ゼロ依存 RFC 8259 JSON パーサ＆シリアライザ
- `crypto.rs`: ゼロ依存 SHA-256 / PKCE S256 / Base64 / CSPRNG / URL・HTML エスケープ

## テスト

```bash
cargo test
```
