# zootoh

ローカルファイルを S3 にバックアップする個人用ツール (macOS)。

- S3 の署名 (SigV4)・HTTP クライアント・設定・マニフェスト・ファイル走査は自前実装
- 圧縮 (gzip)・SQLite のスナップショット・キーチェーン・通知は macOS 同梱のコマンドを使う
- 外部クレートは暗号まわりだけ: `aes-gcm` / `aead` / `sha2` / `hmac` / `getrandom` (RustCrypto)、TLS に `rustls` (aws-lc-rs、ポスト量子鍵交換を優先) と `webpki-roots`
- バックアップ対象はファイル・フォルダ単位で複数指定でき、対象ごとにクライアント側暗号化の有無・除外・SQLite スナップショットを選べる
- 暗号化は 2 種類を選べる / 併用できる
  - `client_encryption = true`: 送る前に AES-256-GCM (1 MiB チャンクの STREAM 構成) で暗号化し、S3 のキー名も HMAC で不透明化する。鍵は macOS ログインキーチェーンにだけ置く
  - `sse = s3 | kms`: S3 側の暗号化 (SSE-S3 / SSE-KMS)
- 定期実行は launchd

## セットアップ

```sh
cargo install --path .        # ~/.cargo/bin/zootoh
zootoh init                   # ~/.config/zootoh/config のひな形と暗号化鍵を作る
zootoh key export             # 鍵を表示。紙やパスワードマネージャなど別の安全な場所に保管する
$EDITOR ~/.config/zootoh/config
zootoh backup --dry-run
zootoh backup
zootoh launchd 3600           # 1 時間ごとの LaunchAgent を書き出す (読み込み方法が表示される)
```

**鍵を失うと、クライアント側暗号化したバックアップは復元できません。** 必ず `zootoh key export` の出力を別に保管してください。
別のマシンで復元するときは `zootoh key import < key.txt` で入れます。

AWS 認証情報は環境変数 (`AWS_ACCESS_KEY_ID` など) か `~/.aws/credentials` の `aws_profile` で指定したプロファイルから読みます。
launchd から動かすときは環境変数が無いので `~/.aws/credentials` を使います。

### 失敗に気づくために

- `zootoh status` で最後の成功・最後の実行 (終了コード)・launchd に登録されているかが見られる
- launchd の登録が外れたり Mac が長く止まっていたりすると zootoh 自体が動かないので、通知では気づけない。
  シェルの起動時に `zootoh status --check` を呼ぶと、異常なとき (未登録、最後の成功が 24 時間以上前、直近の実行が失敗) だけ警告が出る:

  ```sh
  # ~/.zshrc
  command -v zootoh >/dev/null && zootoh status --check
  ```

- launchd からは `zootoh backup --notify` で動く。エラーがあった回は macOS の通知を出す (初回は通知の許可を求められることがある)
- ログには 1 回ごとに開始・終了の時刻と終了コードが残る (0: 成功、1: 一部のファイルでエラー、2: 全体が失敗、3: 固まったので中断)
- 固まり対策: ファイルの読み書き・送受信などが 10 分間まったく進まなければ中断して終了する (launchd は前の実行が終わるまで次を起動しないため)。全体の所要時間には上限を付けないので、大きなアップロードが長くかかるだけなら止めない。通信は接続 30 秒・読み書き 120 秒、外部コマンドは `sqlite3` 10 分・`security` 30 秒・`osascript` / `date` 15 秒で打ち切る
- ログ (`~/Library/Logs/zootoh.log`) は 1 MiB を超えると実行の最後に `zootoh.log.1` へ回し、`.3` まで残す (launchd から動いたときだけ。手動実行では触らない)
- 設定した対象が見つからない (移動・削除・外付けディスク未接続など) ときは、その対象だけ飛ばしてエラーに数え、ほかの対象は続ける。全対象が見つからなければ全体を失敗にする。見つからなかった対象のファイルは「ローカルに無い」の印を付けずにそのままにする
- 暗号化する対象が無ければキーチェーンには触らない

### launchd と macOS のプライバシー保護

`~/Documents` や `~/Desktop` などを対象にする場合、launchd から起動した `zootoh` は TCC によって読み取りを拒否されます。
システム設定 → プライバシーとセキュリティ → フルディスクアクセス に `~/.cargo/bin/zootoh` を追加してください。
ログは `~/Library/Logs/zootoh.log` (ファイルパスが記録されます)。

## 対象ごとの設定

`[<絶対パス>]` の見出しを書くと、その下の行はその対象だけの設定になります。見出しより前が全体設定です。

```ini
bucket = my-backup-bucket
region = ap-northeast-1
prefix = zootoh/my-mac
exclude = .DS_Store
# 既定値。見出し側で上書きできる
client_encryption = true
sse = s3

# 既定値のままなら 1 行で
source = /Users/me/Documents/secret

[/Users/me/Projects/notes]
client_encryption = false
# 全体の exclude に足される
exclude = node_modules

[/Users/me/.local/share/mytool/data.db]
sqlite = true
```

- 行末コメントは書けない (`#` は行頭のみ)
- 見出しの中で書けるのは `client_encryption`・`exclude`・`sqlite`・`compress` だけ (`bucket` などを見出しの後に書くとエラー)
- `client_encryption` は全体か見出しのどちらかで必ず明示する (どちらにも無ければエラー)
- 対象が入れ子になっているとき (フォルダの中のファイルを別設定にしたいなど)、内側の対象は外側を走査するときに飛ばされ、内側の設定が使われる
- 暗号化する対象が 1 つでもあれば、マニフェスト (パス一覧) は暗号化される。全対象が `client_encryption = false` のときだけ平文
- `client_encryption = false` のファイルは `files/<絶対パス>` に置かれるので、パスは S3 上で見える

### 圧縮 (`compress = true`)

送る前に macOS 同梱の `/usr/bin/gzip` で圧縮します (SQLite のファイルならおおむね 1/4。バージョニングで溜まる古い版も小さくなる)。
全体に書けば既定値、見出しに書けばその対象だけ。省略時は圧縮しない。

- 暗号化と併用すると、圧縮してから暗号化する
- マニフェストには圧縮前のサイズとハッシュを記録し、復元時は展開してから確かめる
- `client_encryption = false` の圧縮したファイルは `files/<絶対パス>.gz` に置かれる。圧縮の有無を切り替えると次回に送り直し、前の形式のオブジェクトは残る
- `zootoh list` では圧縮したファイルに `Z` が付く。`zootoh versions <パス>` は今の置き場所の版だけを出す (切り替える前の版も `--at` での復元には使われる)

### SQLite データベース (`sqlite = true`)

使用中の DB ファイルをそのまま読むと、書き込み途中の状態や、WAL モードで `-wal` にしか入っていない更新を取りこぼします。
`sqlite = true` の対象は macOS 同梱の `/usr/bin/sqlite3` の `.backup` で一貫したスナップショットを 1 ファイルに書き出してから送ります
(他プロセスが書き込み中なら最大 30 秒待つ)。復元されるのはそのスナップショットで、`-wal` / `-shm` は不要です。

- ファイルにだけ指定できる (フォルダはエラー)。フォルダの中に DB がある場合は、DB ファイルを別の見出しにする
- 変更の判定は DB 本体と `-wal` の mtime。変わっていればスナップショットを取り、中身のハッシュが同じなら送らない
- 送る前にスナップショットに `PRAGMA quick_check` をかけ、`ok` でなければ送らずにエラーにする (壊れた DB で S3 上の正常な版を上書きしない。前回の版がそのまま残る)
- DB と同じフォルダを別の対象にしているなら、`exclude = *.db-wal` / `*.db-shm` などで付随ファイルを除外しておくとよい

## S3 側の推奨設定

- バケットのバージョニングを有効にする (上書き・誤削除からの保護。zootoh は同じパスを同じキーに上書きする)
- パブリックアクセスブロックを有効にする
- 必要ならライフサイクルで古いバージョンを期限切れにする

### IAM ポリシー (最小権限の例)

`ListBucket` は、存在しないオブジェクトに対して 403 ではなく 404 を返させるために必要です (初回のマニフェスト取得で使う)。
`ListBucketVersions` と `GetObjectVersion` は過去の版の復元 (`--at`・`versions`) だけで使います。

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:PutObject", "s3:GetObject", "s3:GetObjectVersion"],
      "Resource": "arn:aws:s3:::my-backup-bucket/zootoh/my-mac/*"
    },
    {
      "Effect": "Allow",
      "Action": ["s3:ListBucket", "s3:ListBucketVersions"],
      "Resource": "arn:aws:s3:::my-backup-bucket",
      "Condition": { "StringLike": { "s3:prefix": "zootoh/my-mac/*" } }
    }
  ]
}
```

`sse = kms` なら KMS キーへの `kms:GenerateDataKey` と `kms:Decrypt` も必要です。

## コマンド

| コマンド | 内容 |
|---|---|
| `zootoh backup [--dry-run] [--notify]` | 変更されたファイルだけアップロード (サイズ・mtime で判定し、中身のハッシュが同じなら送らない)。何も変わっていなければ S3 へのリクエストは 0 回 |
| `zootoh list [--all]` | S3 上のマニフェストにあるファイル一覧 |
| `zootoh restore <dir> [--only <prefix>] [--all] [--overwrite]` | `<dir>/Users/...` のように元の絶対パス構造で復元。中身がマニフェストのハッシュと合わないファイルは置かずにエラーにする |
| `zootoh list --at <時刻>` / `restore <dir> --at <時刻>` | その時刻の時点のバックアップを一覧・復元 (下記) |
| `zootoh status [--check]` | 最後の成功・最後の実行・launchd の登録状況 (`--check` は異常なときだけ警告して終了コード 1) |
| `zootoh versions [<パス>]` | バックアップの時点の一覧。パスを付けるとそのファイルの版 (時刻・サイズ) の一覧 |
| `zootoh key export` / `key import [--force]` | 鍵の書き出し・取り込み |
| `zootoh launchd <秒>` | LaunchAgent plist を `~/Library/LaunchAgents/local.zootoh.backup.plist` に書く (`backup --notify` で起動) |
| `zootoh --version` | バージョンとビルド元のコミット (例: `zootoh 0.1.0 (c4a9e7c 2026-12-05)`、未コミットの変更を含むビルドは `-dirty`) |

## 過去の版の復元

バケットのバージョニングが有効なら、上書きされた前の版から戻せます (IAM に `s3:ListBucketVersions` と `s3:GetObjectVersion` が必要)。

```sh
zootoh versions                                   # 何かが変わったバックアップの時刻の一覧
zootoh versions /Users/me/.local/share/mytool/data.db   # そのファイルが送られた時刻の一覧
zootoh list --at "2026-12-04 18:00"               # その時点のファイル一覧
zootoh restore ~/restored --at "2026-12-04 18:00" --only /Users/me/.local/share/mytool/data.db
```

- 時刻はこの Mac の地方時で `YYYY-MM-DD HH:MM[:SS]`
- その時刻以前で一番新しいマニフェストの版を使い、各ファイルはそのマニフェストより前で一番新しい版を取る。中身はマニフェストのハッシュで確かめる
- `--at` を付けなければ今までどおり最新を使う (この権限も不要)

## S3 上の配置

```
<prefix>/manifest              パス → オブジェクトの対応表 (client_encryption 時は暗号化)
<prefix>/objects/<64桁hex>     client_encryption = true のファイル (名前は HMAC-SHA256(パス))
<prefix>/files/<絶対パス>       client_encryption = false のファイル (compress = true なら末尾に .gz)
```

ローカルの状態は `~/Library/Application Support/zootoh/` (マニフェストのコピー、ロックファイル、最後の実行の記録 `status`)。

## 暗号化オブジェクトの形式

`"ZTH1"` (4B) ‖ nonce prefix (7B) ‖ チャンク列。各チャンクは平文 1 MiB を AES-256-GCM で暗号化したもの (+16B タグ)。
nonce は STREAM 構成 (prefix ‖ 32bit カウンタ ‖ 最終フラグ) で、チャンクの並べ替え・削除・切り詰めを検出します。
AAD にヘッダーと S3 キーを含めるので、別オブジェクトとの差し替えも検出します。
内容鍵と名前鍵はマスター鍵から HMAC-SHA256 で用途別に導出します。

## 制限

- 1 オブジェクト 5 GiB まで (マルチパートアップロード未実装)
- シンボリックリンクはたどらず、保存もしない。パーミッション・拡張属性は保存しない (mtime は復元する)
- ローカルで消えたファイルは S3 からは消さない (マニフェストで「ローカルに無い」と印を付け、`--all` で復元可能)
- `sse` や `storage_class` を変えても、既存オブジェクトは中身が変わるまで再送しない
- 対象の `client_encryption` を切り替えると次回に送り直すが、前の形式のオブジェクトは S3 に残る (自動では消さない)

## テスト

```sh
cargo test                    # 単体テスト (SigV4 は AWS ドキュメントの例で検証)
cargo test -- --ignored       # 実際に S3 へ TLS 接続する (認証なし)
```
