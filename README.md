# zootoh

ローカルファイルを S3 にバックアップする個人用ツール (macOS)。

- S3 の署名 (SigV4)・HTTP クライアント・設定・マニフェスト・ファイル走査は自前実装
- 外部クレートは暗号まわりだけ: `aes-gcm` / `aead` / `sha2` / `hmac` / `getrandom` (RustCrypto)、TLS に `rustls` (aws-lc-rs、ポスト量子鍵交換を優先) と `webpki-roots`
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

### launchd と macOS のプライバシー保護

`~/Documents` や `~/Desktop` などを対象にする場合、launchd から起動した `zootoh` は TCC によって読み取りを拒否されます。
システム設定 → プライバシーとセキュリティ → フルディスクアクセス に `~/.cargo/bin/zootoh` を追加してください。
ログは `~/Library/Logs/zootoh.log` (ファイルパスが記録されます)。

## S3 側の推奨設定

- バケットのバージョニングを有効にする (上書き・誤削除からの保護。zootoh は同じパスを同じキーに上書きする)
- パブリックアクセスブロックを有効にする
- 必要ならライフサイクルで古いバージョンを期限切れにする

### IAM ポリシー (最小権限の例)

`ListBucket` は、存在しないオブジェクトに対して 403 ではなく 404 を返させるために必要です (初回のマニフェスト取得で使う)。

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:PutObject", "s3:GetObject"],
      "Resource": "arn:aws:s3:::my-backup-bucket/zootoh/my-mac/*"
    },
    {
      "Effect": "Allow",
      "Action": "s3:ListBucket",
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
| `zootoh backup [--dry-run]` | 変更されたファイルだけアップロード (サイズ・mtime で判定し、中身のハッシュが同じなら送らない) |
| `zootoh list [--all]` | S3 上のマニフェストにあるファイル一覧 |
| `zootoh restore <dir> [--only <prefix>] [--all] [--overwrite]` | `<dir>/Users/...` のように元の絶対パス構造で復元 |
| `zootoh key export` / `key import [--force]` | 鍵の書き出し・取り込み |
| `zootoh launchd <秒>` | LaunchAgent plist を `~/Library/LaunchAgents/local.zootoh.backup.plist` に書く |

## S3 上の配置

```
<prefix>/manifest              パス → オブジェクトの対応表 (client_encryption 時は暗号化)
<prefix>/objects/<64桁hex>     client_encryption = true のファイル (名前は HMAC-SHA256(パス))
<prefix>/files/<絶対パス>       client_encryption = false のファイル
```

ローカルの状態は `~/Library/Application Support/zootoh/` (マニフェストのコピーとロックファイル)。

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

## テスト

```sh
cargo test                    # 単体テスト (SigV4 は AWS ドキュメントの例で検証)
cargo test -- --ignored       # 実際に S3 へ TLS 接続する (認証なし)
```
