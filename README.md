# PII Guard

[![selftest](https://github.com/milkywebboy/pii-guard-jp/actions/workflows/test.yml/badge.svg)](https://github.com/milkywebboy/pii-guard-jp/actions/workflows/test.yml)

**Claude Code と Codex に送る前に、顧客情報・個人情報・認証情報をローカルで止めるプラグイン。**

[動作デモ](https://dev.milkywebboy.chatgpt.site/pii-guard/?lang=ja#demo) · [Codex に導入](https://dev.milkywebboy.chatgpt.site/pii-guard/?lang=ja&client=codex#install) · [Claude Code に導入](https://dev.milkywebboy.chatgpt.site/pii-guard/?lang=ja&client=claude#install) · [English guide](docs/en.md) · [リリース](https://github.com/milkywebboy/pii-guard-jp/releases)

[![メール、電話番号、郵便番号を端末内で検出し、該当箇所を隠す仕組みのイメージ](assets/prompt-check.png)](https://dev.milkywebboy.chatgpt.site/pii-guard/?lang=ja#demo)

コーディングエージェントに打つプロンプトは、そのままリモートのモデルに送られます。
顧客名の入った議事録、貼り付けた顧客一覧の CSV、担当者の連絡先、スタックトレースに混ざった本番トークン。
一度 Enter を押したら取り消せません。

PII Guard は `UserPromptSubmit` フックとして動き、**送信前に**プロンプトを検査して止めます。
ネットワーク通信なし、外部依存なし、テレメトリなし。Python 標準ライブラリだけで動きます。

```
🛑 個人情報・機密情報の可能性があるため、Claude への送信を止めました（PII Guard）

  ・顧客名: 2件  例: 架**事
  ・氏名: 1件  例: 高*
  ・メールアドレス: 1件  例: k.t********.jp

マスク済みの本文をクリップボードにコピーしました。入力欄に残った元の本文を消してから、貼り直してください
元の本文の退避先: ~/.claude/plugins/data/pii-guard-jp-milkywebboy/blocked/20260922-200812.txt
意図的に送る場合は、本文のどこかに #pii-ok を書いて再送してください
```

クリップボードには、依頼の意味が通る形で名前だけを隠した本文が入ります。同じ会社には同じ番号が付きます。

```
[顧客名1を削除]の[氏名を削除]様（[メールアドレスを削除]）に、[顧客名2を削除]との比較表を送る文面を書いて
```

## インストール

ここでは 1 人で使う場合の手順を説明します。組織の全員に配る場合は [チームで配る](#チームで配る) を見てください。

### Claude Code で使う

```bash
claude plugin marketplace add milkywebboy/pii-guard-jp
claude plugin install pii-guard-jp@milkywebboy
```

対話セッション内からは `/plugin marketplace add milkywebboy/pii-guard-jp` でも同じです。
**インストール後、Claude Code の再起動が必要です。**

効いているかの確認:

```bash
claude -p "連絡先は 090-1234-5678 です"
```

`🛑 個人情報・機密情報の可能性があるため、Claude への送信を止めました` と出れば成功です。
古い Claude Code の `claude -p` は、止まったときに何も表示しません。返事が出なければ止まっています。

更新するとき:

```bash
claude plugin marketplace update milkywebboy
claude plugin update pii-guard-jp@milkywebboy
```

**以前の名前（`pii-guard@claude-pii-guard`）で入れた人へ**: そのままでも検査は続き、更新も届きます。
ただ、この README のコマンドとパスは新しい名前で書いているので、上の手順で入れてから、古いほうを外してください。
顧客名の辞書と個人の設定は残ります。

```bash
claude plugin marketplace remove claude-pii-guard
```

### Codex で使う

```bash
codex plugin marketplace add milkywebboy/pii-guard-jp
codex plugin add pii-guard-jp@milkywebboy
```

続けて `codex` を起動すると「Hooks need review」と表示されるので、**2. Trust all and continue** を選びます
（デスクトップアプリでは、入力欄の **Review hooks** から承認します）。
**承認するまで検査は動かず、プロンプトはそのまま送られます。**

効いているかの確認:

```bash
codex exec --skip-git-repo-check "連絡先は 090-1234-5678 です"
```

`hook: UserPromptSubmit Blocked` と出れば成功です。

更新するとき:

```bash
codex plugin marketplace upgrade milkywebboy
```

更新したあとは、もう一度 `codex` を起動して承認してください。承認するまでは、すべてのプロンプトが止まります。

設定と顧客名の辞書は、Claude Code と共通です。どちらかで登録すれば両方で効きます。

### このあと必ず

[顧客名を登録する](#顧客名を登録する) に進んでください。**実際の顧客名は、登録するまで守られません。**

### 動作環境

- **Claude Code v2.1.76 以降**（2.1.76 と 2.1.358 で確認）、または **Codex CLI 0.157 以降**（0.157.0 と 0.180.0 で確認）
- **Python 3.8 以降**（macOS と多くの Linux には標準で入っています）。見つからないときは、検査できないので送信を止めます
- Windows は、実機では未検証です。Codex では PowerShell から起動するところまでを CI で確かめています

### インストールする前に

これは**あなたが打つ全てのプロンプトを読むフック**です。他人の作ったそういうものを、中身を見ずに入れるべきではありません。

[`scripts/pii_guard.py`](scripts/pii_guard.py) がその全てです。依存ゼロの 1 ファイル、約 2,900 行（うち約 220 行は苗字などの語の一覧）。
[`scripts/run.sh`](scripts/run.sh) は、使える Python を探してこれを起動するだけです。
ネットワーク通信は一切ありません（`import` に `urllib` も `requests` も `socket` もないことを確認できます）。

## 検出するもの

**顧客・取引先**

| 種別 | 判定方法 |
|---|---|
| **顧客名 / 顧客担当者名** | 手元の辞書との照合（[顧客名を登録する](#顧客名を登録する)）。全角と半角、大文字と小文字、`髙橋` と `高橋`、空白の有無、`kakuu-pay` や `getKakuuPayClient` のような書き方の違いも同じ名前として扱う |
| **会社名** | `株式会社`・`(株)`・`Inc.` などの法人格、`御中`・`様`、`会社名:`、「◯◯社との定例」などの手がかり |
| **氏名** | 苗字の一覧と名前に使う字の並び、`氏名:`・`様`・役職、メールの差出人と署名 |
| **表** | CSV、表計算からの貼り付け、Markdown の見出しを読み、会社名・担当者・氏名・生年月日・パスワードの列を隠す |
| 機密表示 | `【社外秘】`、`CONFIDENTIAL`、「本資料は機密情報を含みます」など |

**個人情報・番号**

| 種別 | 判定方法 |
|---|---|
| メールアドレス | 除外ドメイン以外 |
| 電話番号 | 日本の固定・携帯・`+81`（桁数検証あり）。`0120`/`0800`/`0570` は除外 |
| 郵便番号 | `〒` + 7桁 |
| **住所** | 都道府県あり・なしの両形式、郡部、`1-2-3` と `1丁目2番3号` の両表記、建物名と部屋番号 |
| 生年月日 | キーワード同伴時、または「昭和60年4月12日生まれ」 |
| クレジットカード番号 | **Luhn チェック** + ブランド接頭辞。決済事業者が公開するテスト番号（`4242...` 等 18 種）は除外 |
| マイナンバー | **チェックデジット検証**、またはキーワード + 12桁。同一数字の繰り返しは除外 |
| 法人番号 / インボイス番号 | **チェックデジット検証** + キーワードまたは `T` |
| 口座番号 / パスポート番号 | キーワード同伴時のみ |
| 身分証・保険の番号 | 運転免許証、在留カード、基礎年金番号など。キーワード同伴時のみ |

**認証情報**

| 種別 | 判定方法 |
|---|---|
| 秘密鍵 | `-----BEGIN ... PRIVATE KEY-----` から鍵の本体の終わりまで |
| APIキー / トークン | AWS・GitHub・Anthropic・OpenAI・Slack・GCP・GitLab・Stripe 等の形式 |
| JWT | 3 セグメント構造 |
| パスワード / 認証情報 | `PASSWORD=`、`secret:`、`パスワードは`、`ID/PW:`、次の行に書かれた値、`mysql -p…`、`curl -u …` 等（プレースホルダは除外） |
| URL 内の認証情報 | `postgres://user:pass@…`、署名付き URL、Webhook、Slack の招待リンク、会議 URL のパスコード、RPC の API キー |
| ウォレット | 秘密鍵とシードフレーズ（Hardhat などが公開している開発用の鍵は除外） |

単なる正規表現の羅列ではなく、**チェックサム検証・キーワード同伴条件・除外リスト**で誤検知を抑えています。
一度見つけた名前は、同じ本文のほかの場所でも隠します。件名の「架空商事様」だけを隠して、本文の「架空商事」を残すことはありません。

## 誤検知しないもの

セマンティックバージョン、ISO 日付、コミット SHA、UUID、`localhost:3000`、
`os.getenv("API_KEY")`、`your_password_here`、ポート範囲、金額、16進カラーコード、
**決済のテストカード番号**、**フリーダイヤル**、`地区1-2`、`横浜市西区の店舗1-2`、
「株式会社の設立手続き」、「〇〇株式会社」、「山田太郎」、「ユーザー様」、「10社からの見積」、「Google社のAPI」、
「田中さんの PR をレビューして」、トランザクションハッシュ など。

開発者がテストカード番号やフリーダイヤルを貼るのは正当な作業です。それを止めるツールは現場で使われません。

```bash
python3 scripts/pii_guard.py --selftest   # 238 ケース（検出 115 / 誤検知 75 / 顧客辞書 24 / 許可設定 12 / 独自ルール 12）
python3 -m unittest discover tests        # フックを実際に起動して、必ず止まることを確かめる 59 件
```

## 顧客名を登録する

「ヒバリの見積を直して」と書かれたとき、それが顧客の名前かどうかは、文面だけでは分かりません。
手元の顧客一覧から辞書を作ると、法人格や敬称が付いていなくても止められます。

**実際の顧客名は、このリポジトリにも設定ファイルにも入りません。** 辞書はあなたの PC の中だけに作られます。

### 1. 顧客一覧を取り込む

Notion・Salesforce・kintone・Excel などから顧客一覧を CSV で書き出し、**ターミナルで自分で**実行します
（Claude や Codex に頼むと、顧客一覧を AI に読ませることになります）。

```bash
python3 ~/.claude/plugins/marketplaces/milkywebboy/scripts/pii_guard.py --import-clients ~/Downloads/clients.csv
```

Codex だけに入れている場合は、こちらです。

```bash
python3 ~/.codex/plugins/cache/milkywebboy/pii-guard-jp/*/scripts/pii_guard.py --import-clients ~/Downloads/clients.csv
```

```
読み込み: 3 行  会社名の列「会社名」 / 担当者の列「担当者名」
顧客名: 3 件を追加、0 件は登録済み（うち 1 件は短い名前や一般的な語なので、文脈があるときだけ止めます）
顧客担当者名: 3 件を追加、0 件は登録済み
保存先: ~/.claude/pii-guard/dictionaries
```

- CSV、TSV、Notion の書き出し ZIP をそのまま読めます。複数のファイルを並べても構いません
- 会社名と担当者の列は、見出しから自動で探します。見つからないときは `--company-column 列名` と `--contact-column 列名` で指定します
- メールアドレスや URL の列があれば、その会社のドメインも別名として登録します
- 画面に出るのは件数と列名だけです。名前は表示しません
- 顧客が増えたら、もう一度実行してください。重複は登録されず、手で直した行もそのまま残ります

### 2. AI に辞書を読ませない

辞書は顧客名簿そのものです。Claude Code が読めないように、`~/.claude/settings.json` に追加してください。
どちらも 2 つ目のパスは、止めた本文の退避先です。

```json
{
  "permissions": {
    "deny": [
      "Read(~/.claude/pii-guard/**)",
      "Read(~/.claude/plugins/data/pii-guard-*/**)"
    ]
  }
}
```

Codex では `~/.codex/config.toml` に追加します。`default_permissions` の行は、ファイルの先頭に書いてください。

```toml
default_permissions = "guarded"

[permissions.guarded]
extends = ":workspace"

[permissions.guarded.filesystem]
"~/.claude/pii-guard" = "deny"
"~/.codex/plugins/data/pii-guard-jp-milkywebboy" = "deny"
```

Codex は、止めた本文も入力履歴（`~/.codex/history.jsonl`）に残します。残したくないときは、これも追加してください。

```toml
[history]
persistence = "none"
```

### 3. 自社名と自分の名前を許可する

自社名や自分の署名まで止まると使いにくいので、`~/.claude/pii-guard.config.json` で許可します。

```json
{
  "allow_names": ["カクウテック", "高橋 恵介"],
  "allow_patterns": ["@kakuutech\\.example$"]
}
```

通すのは、その名前と、部署や文書の名前が続くもの（カクウテック福岡支社、カクウテック就業規則）です。
名前を含むだけの別の会社（カクウテックサービス）は止まります。自社の話なのに止まるときは、その書き方も `allow_names` に足してください。

顧客の案件のリポジトリでは、その顧客の名前がコードにもパスにも出てきます。
そのリポジトリの `.claude/pii-guard.json` で、その顧客の名前だけを `allow_names` に入れてください。ほかの顧客名は止まったままです。

### 辞書を手で直す

`~/.claude/pii-guard/dictionaries/clients.txt` は、1 行 1 社のテキストファイルです。

```
株式会社架空商事 | KSJ | kakuu-shoji.example
?アルファ
# カクウペイ株式会社
```

| 書き方 | 意味 |
|---|---|
| `\|` | 別名。略称、英語名、旧社名、ドメインなど。どれで書いても同じ会社として扱う |
| `?` | 「アルファ版」のような一般的な語と区別できない名前。「アルファ様」「アルファ社」「アルファの案件」のような文脈があるときだけ止める |
| `#` | 登録しない。もう一度取り込んでも復活しない。「株式会社」などが付いていれば会社名として止まるので、送ってよい名前は `allow_names` にも入れる |

同じ場所に `projects.txt` を置けば、案件名も止められます。ファイル名がルールの `id` になり、1 行目の `# label: 案件名` が表示名になります。

### チームで配る

辞書を**公開リポジトリに入れないでください**。配り方は 2 つあります。

#### 組織のプラグインとして配る

Claude（Team / Enterprise）と ChatGPT（Business / Enterprise）では、辞書を同梱した社内版を管理画面から全員に配れます。
同じ ZIP を両方に使えます。

1. このリポジトリをコピーし、辞書（`clients.txt` など）を `dictionaries/` に置く。
   `config.default.json` には `"dictionaries": ["dictionaries"]` と、自社名の `allow_names` を書く
2. `.claude-plugin/plugin.json`、`.claude-plugin/marketplace.json`（2 か所。以前の名前 `pii-guard` の項目は消す）、
   `.codex-plugin/plugin.json` の `name` を、すべて `pii-guard-mycompany` のような別の名前にする。
   公開版と同じ名前だと、公開版を入れている人には社内の辞書が効かないことがある
3. ZIP にして、管理画面からアップロードする
   - **Claude**: [Plugins & skills](https://claude.ai/admin-settings/skills) に追加し、**Required** にする
   - **ChatGPT**: Admin console の **Plugins → Add → Upload plugin** で追加し、Installation policy を **Installed** にする
4. 辞書を直したら、2 つの `plugin.json` の `version` を上げてアップロードし直す。番号が同じだと、直した辞書が届かない

**Codex を使う人は、最初に一度だけ `~/.codex/config.toml` の末尾に次の 2 行を書き足してください。**

```toml
[plugins."pii-guard-mycompany@workspace-directory"]
enabled = true
```

この 2 行がないと、Codex は起動するたびにサーバーから一覧を受け取り終えるまで検査を始めません。
起動した直後のプロンプトと `codex exec` は、**検査されずに送られます**。
会社のリポジトリの `.codex/config.toml` に書いてコミットしておけば、そのリポジトリを Codex で信頼した全員に効きます。
「Hooks need review」と表示された場合は、**Trust all and continue** を選んでください。

辞書と退避先は、次の場所です。[AI に読ませない設定](#2-ai-に辞書を読ませない)も合わせて変えてください。

| | 辞書 | 退避先 |
|---|---|---|
| Claude Code | `~/.claude/plugins/**/dictionaries/**` | `~/.claude/plugins/data/pii-guard-mycompany-*/**` |
| Codex | `~/.codex/plugins/cache/workspace-directory/pii-guard-mycompany` | `~/.codex/plugins/data/pii-guard-mycompany-workspace-directory` |

ChatGPT に辞書を置きたくない場合は、Claude にだけ配り、Codex には各自が入れます。
上の 2 行は不要です。最初に `codex` を起動したときに承認すれば、そのあと Claude Code が受け取った新しい辞書は Codex でもそのまま使われます。

```bash
codex plugin marketplace add ~/.claude/plugins/synced/*/pii-guard-mycompany
codex plugin add pii-guard-mycompany@pii-guard-mycompany
```

#### 共有フォルダから読む

社内の共有フォルダか非公開リポジトリに辞書を置き、各自の `~/.claude/pii-guard.config.json` からフォルダを指します。

```json
{"dictionaries": ["~/CompanyShare/pii-dictionaries"]}
```

フォルダの中の `*.txt` をすべて読みます。見つからないときや読めないときは、送信のたびに画面で知らせます。

## 設定

以下の順に読み込まれ、後のものが優先されます。

1. `config.default.json`（プラグイン同梱）
2. `~/.claude/pii-guard.config.json`（個人設定）
3. リポジトリの `.claude/pii-guard.json`（リポジトリ設定・コミット可）

```json
{
  "rules": {
    "company": "warn",
    "email": "off"
  },
  "allow_names": ["カクウテック"],
  "allow_patterns": ["@mycompany\\.example$"],
  "bypass_marker": "#pii-ok",
  "copy_masked_to_clipboard": true,
  "retention_days": 7
}
```

`rules` の値は、`block`（送信を止める。すべてのルールの既定）、`warn`（送信し、AI に注意喚起する）、`off`（無効）のどれかです。
ルールの `id` と今の設定は `--rules` で確認できます。JSON にコメントは書けません。設定に誤りがあるときは、送信のたびに画面で知らせます。

`rules` はルールごとに上書きされ、`custom_rules`・`allow_names`・`dictionaries` は層をまたいで足し算されます。
`allow_patterns` などそれ以外の項目は、後の層がまるごと置き換えます。

`company` と `person` は手がかりからの推測です。止まりすぎると感じたら、この 2 つを `warn` にしてください。
辞書に登録した顧客名（`clients` / `contacts`）は止めたままにできます。

チームで配る場合は 3 のリポジトリ設定に置くと、クローンした全員に同じポリシーが効きます。

## 独自ルールを追加する

社員番号、顧客ID、社内システムの識別子 — 守りたいものは組織ごとに違います。
設定に `custom_rules` を足すだけで検出器を増やせます。**コード変更もビルドも不要です。**

```json
{
  "custom_rules": [
    {
      "id": "employee_id",
      "label": "社員番号",
      "pattern": "EMP-[0-9]{6}",
      "severity": "block"
    }
  ]
}
```

| フィールド | 必須 | 説明 |
|---|---|---|
| `id` | ✓ | ルールの識別子。`rules` で severity を上書きするときにも使う |
| `pattern` | ✓ | Python の正規表現 |
| `label` | | 表示名。既定は `id` |
| `severity` | | `block`（既定）/ `warn` / `off` |
| `flags` | | `i` 大文字小文字無視、`m`、`s`、`x` |
| `requires` | | この正規表現が本文のどこかに無ければ発火しない |
| `validate` | | `luhn`、`mynumber`、`corporate`（法人番号）。一致部分の数字でチェックサムを検証 |

### 書いて、試す

設定に入れる前に、その場で試せます。

```bash
python3 scripts/pii_guard.py --test-rule 'EMP-[0-9]{6}' '担当は EMP-104829 です'
```

一致箇所と、そのまま貼り付けられる設定 JSON が出力されます。

```bash
python3 scripts/pii_guard.py --rules
```

今どのルールが、どの設定ファイルから効いているかを一覧できます。

### 誤検知を減らす2つの道具

**`requires`** — `A-9931` のような短い ID は、そのままでは型番と区別できません。

```json
{"id": "case_id", "label": "案件番号", "pattern": "A-[0-9]{4}", "requires": "案件|チケット"}
```

本文に「案件」または「チケット」がある時だけ発火します。

**`validate`** — 桁数だけ合う数字を落とせます。

```json
{"id": "member_no", "label": "会員番号", "pattern": "MB[0-9]{10}", "validate": "luhn"}
```

### チームのルールと個人のルールは共存する

`custom_rules` は**層をまたいで足し算**されます。上書きではありません。

- 組織の必須ルール → リポジトリの `.claude/pii-guard.json`（コミットする）
- 自分だけのルール → `~/.claude/pii-guard.config.json`

同じ `id` があれば上の層（プロジェクト）が勝ちます。

壊れたルールは **警告を出してスキップ** されます。誰か1人の正規表現の打ち間違いで、
全員のプロンプトが止まることはありません。

## 仕組み

```
プロンプト入力 → UserPromptSubmit フック → pii_guard.py（ローカル）
                                              ├─ 検出なし → exit 0 → Claude / Codex へ送信
                                              ├─ warn    → exit 0 + AI に注意喚起
                                              └─ block   → exit 2 → 送信されない
                                                            ├ 元の本文を 0600 で退避
                                                            └ マスク済み本文をクリップボードへ
```

`UserPromptSubmit` フックはプロンプト本文の書き換え（`updatedInput`）に対応していないため、
**ブロック + マスク済み本文をクリップボードに置く**という形で「書き換えて送り直す」を実現しています。

止めた本文は、その後のやり取りにも含まれません。

## 限界（正直に）

- 対象は**入力したプロンプトのみ**です（貼り付けた長文は含みます）。`@ファイル名` で添付したファイル、AI が読むファイル、
  MCP などのツールが取得したデータ、サブエージェントの報告、画像は対象外です。
- claude.ai と ChatGPT の通常のチャット、クラウドで動く Codex のタスクでは動きません。
- Codex では、利用者が `/hooks` で検査を止められます。止められないようにするには、管理者が各 PC に
  [管理用の設定](https://developers.openai.com/codex/enterprise/managed-configuration)を配る必要があります。
- **登録していない会社名**は、法人格・敬称・見出しなどの手がかりがあるときだけ見つけられます。「ヒバリの見積を直して」は登録しないと止まりません。
- **氏名**は、珍しい苗字や名前だと「氏名:」や「様」などの手がかりが必要です。
  「田中さん」のような苗字だけの呼び方は、社内の同僚と区別できないため止めません。
- 病歴、人事評価、金額、未公開の計画といった**自由記述の機微情報**は検出できません。
- 機密表示のある文書は、名前や番号を隠しても中身は機密のままです。送ってよいかは人が判断してください。
- 検査中にエラーが起きたときや、30 秒で終わらなかったときも、**送信を止めます**。
  ただし、Claude Code 2.1.295 より前と Codex 0.173 より前では、時間切れのときにそのまま送られます。
  1MB の貼り付けでも数秒で終わるので、ふだん時間切れになることはありません。
  故障して何も送れなくなったら、Claude Code は `/plugin`、Codex は `/hooks` で無効にできます。
  検出器や辞書の一部だけが失敗したときは、残りの検査を続け、できなかった検査を画面で知らせます。

**最後の砦ではなく、うっかり防止です。**

## 開発記録

- [Codex と Claude Code で、送信が止まることを確かめる](https://dev.milkywebboy.chatgpt.site/notes/guard-hooks) — 初回承認と更新後の違い、検査に失敗した場合の挙動を 5 件のテストで確認します。
- [顧客名の表記が違っても、同じ番号で隠せるか](https://dev.milkywebboy.chatgpt.site/notes/guard-clients) — 2 社を比較する見積依頼で、社名の表記ゆれと略称を試します。

[更新を購読する（Atom）](https://github.com/milkywebboy/pii-guard-jp/releases.atom) · [不具合を報告する](https://github.com/milkywebboy/pii-guard-jp/issues)（実際の顧客名や認証情報は載せないでください）

## ロードマップ

- `PreToolUse` フックで、AI が読み込むファイルの中身も検査する
- 英語圏の PII（SSN、UK NIN、IBAN）対応

## License

MIT
