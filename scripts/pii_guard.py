#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PII Guard - a UserPromptSubmit hook for Claude Code and OpenAI Codex.

Scans the prompt locally before it is sent to the model and blocks it when it
contains credentials, personal data or client names. Nothing leaves the
machine: no network calls, no telemetry, no dependencies beyond the standard
library.

Neither tool lets a UserPromptSubmit hook rewrite the prompt (updatedInput is
not supported there), so a detection blocks the turn instead. The original text
is saved locally for recovery and a masked copy is placed on the clipboard so
the user can paste it straight back.

Your real client names are never part of this file or this repository. They are
read from dictionaries that stay on your machine (see "client dictionaries").

Usage (as a hook):   echo '<event json>' | python3 pii_guard.py
Usage (self-test):   python3 pii_guard.py --selftest
Usage (one-off):     python3 pii_guard.py --scan "text to check"
Usage (clients):     python3 pii_guard.py --import-clients clients.csv
"""

import glob
import json
import os
import platform
import re
import subprocess
import sys
import time
import unicodedata
from bisect import bisect_right
from itertools import accumulate

VERSION = "0.4.0"
HOME = os.path.expanduser("~")
PLUGIN_ROOT = os.environ.get(
    "CLAUDE_PLUGIN_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
DATA_DIR = os.environ.get(
    "CLAUDE_PLUGIN_DATA", os.path.join(HOME, ".claude", "pii-guard")
)
STORE_DIR = os.path.join(DATA_DIR, "blocked")
# 顧客辞書の置き場所。フックから動くときと端末で取り込むときで同じ場所を見るように、
# CLAUDE_PLUGIN_DATA には従わせない。
DICT_DIR = os.path.join(HOME, ".claude", "pii-guard", "dictionaries")

BUILTIN_CONFIG = {
    "enabled": True,
    "bypass_marker": "#pii-ok",
    "rules": {
        "private_key": "block",
        "api_key": "block",
        "jwt": "block",
        "password": "block",
        "secret_url": "block",
        "wallet_key": "block",
        "credit_card": "block",
        "my_number": "block",
        "bank_account": "block",
        "passport": "block",
        "id_document": "block",
        "corporate_number": "block",
        "birthdate": "block",
        "email": "block",
        "phone": "block",
        "postal": "block",
        "address": "block",
        "person": "block",
        "company": "block",
        "confidential": "block",
        "clients": "block",
        "contacts": "block",
        "projects": "block",
    },
    "allow_patterns": [
        r"@(example|test|invalid|localhost)\.",
        r"^(noreply|no-reply)@",
        r"^(foo|bar|hoge|fuga|test|dummy|sample)@",
    ],
    # 止めない名前（自社名など）。会社名・氏名・顧客辞書のルールにだけ効く。
    "allow_names": [],
    # 追加で読む顧客辞書のファイルまたはフォルダ（README「顧客名を登録する」参照）
    "dictionaries": [],
    # 各自が追加する検出ルール（README「独自ルールを追加する」参照）
    "custom_rules": [],
    "save_blocked_prompt": True,
    "copy_masked_to_clipboard": True,
    "retention_days": 7,
}

LABELS = {
    "private_key": ("秘密鍵", "private key"),
    "api_key": ("APIキー/トークン", "API key / token"),
    "jwt": ("JWT", "JWT"),
    "password": ("パスワード/認証情報", "password / credential"),
    "secret_url": ("URL内の認証情報", "credential in a URL"),
    "wallet_key": ("ウォレットの秘密鍵/シードフレーズ", "wallet key / seed phrase"),
    "credit_card": ("クレジットカード番号", "credit card number"),
    "my_number": ("マイナンバー", "My Number"),
    "bank_account": ("口座番号", "bank account number"),
    "passport": ("パスポート番号", "passport number"),
    "id_document": ("身分証・保険の番号", "ID document number"),
    "corporate_number": ("法人番号/インボイス番号", "corporate number"),
    "birthdate": ("生年月日", "date of birth"),
    "email": ("メールアドレス", "email address"),
    "phone": ("電話番号", "phone number"),
    "postal": ("郵便番号", "postal code"),
    "address": ("住所", "street address"),
    "person": ("氏名", "person name"),
    "company": ("会社名", "company name"),
    "confidential": ("機密表示", "confidentiality marking"),
    "clients": ("顧客名", "client name"),
    "contacts": ("顧客担当者名", "client contact"),
    "projects": ("案件名", "project name"),
}

# 同じ範囲に複数のルールが当たったとき、先に書いたものを表示名に使う。
SPECIFICITY = ("clients", "contacts", "projects", "private_key", "wallet_key", "jwt", "api_key",
               "secret_url", "password", "credit_card", "my_number", "id_document", "passport",
               "bank_account", "corporate_number", "birthdate", "email", "phone", "address",
               "postal", "person", "company")
DICT_RULES = ("clients", "contacts", "projects")


def label(rule):
    if rule in CUSTOM_LABELS:
        return CUSTOM_LABELS[rule]
    ja, en = LABELS.get(rule, (rule, rule))
    return ja if lang() == "ja" else en


def lang():
    return "en" if os.environ.get("PII_GUARD_LANG", "ja").lower().startswith("en") else "ja"


# ------------------------------------------------------------------ config

# 層をまたいで足し算する設定。それ以外は上の層が置き換える。
ADDITIVE = ("dictionaries", "allow_names")
LIST_KEYS = ADDITIVE + ("allow_patterns", "custom_rules")
SEVERITIES = ("block", "warn", "off")
CONFIG_PROBLEMS = []  # 効いていない設定。守られていると思い込まないように、利用者に知らせる。


def _merge(base, overlay):
    out = dict(base)
    for k, v in overlay.items():
        if k == "rules" and isinstance(v, dict) and isinstance(out.get(k), dict):
            merged = dict(out[k])
            merged.update(v)
            out[k] = merged
        elif k in ADDITIVE and isinstance(v, list):
            out[k] = list(out.get(k) or []) + [x for x in v if x not in (out.get(k) or [])]
        elif k == "custom_rules" and isinstance(v, list):
            # Rules accumulate across layers: a project rule adds to the
            # engineer's personal rules instead of replacing them. An id
            # defined twice takes the higher layer's definition.
            by_id, order = {}, []
            for rule in list(out.get(k) or []) + v:
                if not isinstance(rule, dict) or not rule.get("id"):
                    continue
                if rule["id"] not in by_id:
                    order.append(rule["id"])
                by_id[rule["id"]] = rule
            out[k] = [by_id[i] for i in order]
        else:
            out[k] = v
    return out


def newest_root():
    """Codex で、設定と辞書を読むフォルダー

    Codex に自分で入れたプラグインは、入れ直して承認し直すまで古いまま残る。
    Claude Code が組織から受け取った同じ名前のプラグインのほうが新しければ、そちらの設定と辞書を使う。
    顧客が増えても、各自が Codex に入れ直さなくて済むようにするため。
    """
    def manifest(root):
        with open(os.path.join(root, ".claude-plugin", "plugin.json"), encoding="utf-8") as f:
            found = json.load(f)
        return found["name"], [int(n) for n in re.findall("[0-9]+", found["version"])]

    root = PLUGIN_ROOT
    try:
        name, version = manifest(root)
        for path in glob.glob(os.path.join(glob.escape(HOME), ".claude", "plugins", "synced", "*", glob.escape(name))):
            found = manifest(path)[1]
            if found > version:
                root, version = path, found
    except (IOError, OSError, ValueError, KeyError, TypeError):
        pass  # 読めないコピーは使わず、自分のフォルダーを使う
    return root


def repository_root(path):
    """path を含むリポジトリの一番上。リポジトリの外なら path のまま"""
    here = path = os.path.abspath(path)
    while not os.path.exists(os.path.join(here, ".git")):
        parent = os.path.dirname(here)
        if parent == here:
            return path
        here = parent
    return here


def config_paths(codex_cwd=None):
    """Lowest precedence first."""
    root, project = PLUGIN_ROOT, os.environ.get("CLAUDE_PROJECT_DIR")
    if codex_cwd:  # Codex は CLAUDE_PROJECT_DIR を渡さない
        root, project = newest_root(), repository_root(codex_cwd)
    paths = [os.path.join(root, "config.default.json"),
             os.path.join(HOME, ".claude", "pii-guard.config.json")]
    if project:
        paths.append(os.path.join(project, ".claude", "pii-guard.json"))
    override = os.environ.get("PII_GUARD_CONFIG")
    if override:
        paths.append(override)
    return paths


def _repair(overlay, path):
    """書き間違いで守りが外れないように直し、直した点を CONFIG_PROBLEMS に残す"""
    where = path.replace(HOME, "~")
    for key in LIST_KEYS:
        if isinstance(overlay.get(key), (str, dict)):
            # [ ] の書き忘れ。文字列のまま回すと、1 文字ずつの正規表現になって何でも許可してしまう。
            overlay[key] = [overlay[key]]
        elif key in overlay and not isinstance(overlay[key], list):
            CONFIG_PROBLEMS.append("{}: {}".format(where, key))
            del overlay[key]
    if "" in overlay.get("allow_patterns", []):  # 空の正規表現は、どんな文字列にも一致する
        overlay["allow_patterns"] = [p for p in overlay["allow_patterns"] if p != ""]
    for rule in overlay.get("custom_rules", []):
        if not (isinstance(rule, dict) and rule.get("id") and rule.get("pattern")):
            CONFIG_PROBLEMS.append("{}: custom_rules {} {}".format(
                where, json.dumps(rule, ensure_ascii=False)[:60],
                "（id と pattern が必要です）" if lang() == "ja" else "(needs an id and a pattern)"))
    rules = overlay.get("rules", {})
    if not isinstance(rules, dict):
        CONFIG_PROBLEMS.append("{}: rules".format(where))
        del overlay["rules"]
        return
    for rule, severity in rules.items():
        if severity is False:
            rules[rule] = "off"
        elif severity not in SEVERITIES:
            CONFIG_PROBLEMS.append("{}: rules.{} = {}".format(where, rule, json.dumps(severity, ensure_ascii=False)))
            rules[rule] = "block"


def load_config(codex_cwd=None):
    cfg = json.loads(json.dumps(BUILTIN_CONFIG))
    del CONFIG_PROBLEMS[:]
    for path in config_paths(codex_cwd):
        try:
            with open(path, "r", encoding="utf-8") as f:
                overlay = json.load(f)
            if not isinstance(overlay, dict):
                raise ValueError("the top level must be an object")
        except (IOError, OSError):
            continue
        except ValueError as exc:
            sys.stderr.write("PII Guard: ignoring invalid config {}: {}\n".format(path, exc))
            CONFIG_PROBLEMS.append(path.replace(HOME, "~") + (" を読めません" if lang() == "ja" else " is not valid"))
            continue
        _repair(overlay, path)
        if isinstance(overlay.get("dictionaries"), list):
            # 相対パスは、それを書いた設定ファイルの場所から数える。
            base = os.path.dirname(os.path.abspath(path))
            overlay["dictionaries"] = [os.path.join(base, os.path.expanduser(str(p)))
                                       for p in overlay["dictionaries"]]
        cfg = _merge(cfg, overlay)
    return cfg


# --------------------------------------------------------------- text prep

_HALF = dict((c, c - 0xFEE0) for c in range(0xFF01, 0xFF5F))         # 全角英数・記号 → 半角
_HALF.update(dict.fromkeys((0x3000, 0xA0), 0x20))                    # 全角スペース
_HALF.update(dict.fromkeys((0x2010, 0x2011, 0x2012, 0x2013, 0x2212), 0x2D))  # ハイフンの異体
# このツール自身が書いたマスク。ラベルの文字（「口座番号」など）を手がかりに数えない。
MASKED_RE = re.compile(r"\[[^\[\]\n]{1,40}(?:を削除| removed)\]")


def normalize(text):
    """Fold full-width ASCII and dash variants without moving a single offset."""
    text = MASKED_RE.sub(lambda m: "*" * len(m.group(0)), text)
    text = text.translate(_HALF)
    return re.sub(r"(?<=[0-9])[ー―—](?=[0-9])", "-", text)


# ------------------------------------------------------ detectors: secrets

SECRET_PATTERNS = [
    ("api_key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{16,}")),
    ("api_key", re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}")),
    ("api_key", re.compile(r"github_pat_[A-Za-z0-9_]{40,}")),
    ("api_key", re.compile(r"(?<![A-Za-z0-9/+])A(?:KIA|SIA)[0-9A-Z]{16}(?![A-Za-z0-9])")),
    ("api_key", re.compile(r"xox[abopsr]-[A-Za-z0-9\-]{10,}")),
    ("api_key", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("api_key", re.compile(r"glpat-[A-Za-z0-9_\-]{16,}")),
    ("api_key", re.compile(r"(?:r8_|hf_|sk_live_|pk_live_|rk_live_)[A-Za-z0-9]{20,}")),
    ("api_key", re.compile(
        r"(?<![A-Za-z0-9])(?:"
        r"GOCSPX-[A-Za-z0-9_\-]{20,}|ya29\.[A-Za-z0-9_\-]{20,}"        # Google OAuth
        r"|SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}"               # SendGrid
        r"|key-[0-9a-f]{32}|xapp-\d-[A-Za-z0-9\-]{20,}"                # Mailgun / Slack app
        r"|npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_\-]{50,}|dckr_pat_[A-Za-z0-9_\-]{20,}"
        r"|(?:ntn_|secret_)[A-Za-z0-9]{40,}|lin_api_[A-Za-z0-9]{32,}|figd_[A-Za-z0-9_\-]{30,}"
        r"|ATATT3[A-Za-z0-9_\-=]{50,}|shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}"  # Atlassian / Shopify
        r"|sbp_[0-9a-f]{40}|sb_secret_[A-Za-z0-9_\-]{20,}|whsec_[A-Za-z0-9+/=]{24,}"
        r"|(?:gsk_|xai-|pplx-)[A-Za-z0-9]{40,}|dop_v1_[0-9a-f]{64}|dapi[0-9a-f]{32}"
        r"|hvs\.[A-Za-z0-9_\-]{24,}|glsa_[A-Za-z0-9]{32}_[0-9a-f]{8}|NRAK-[A-Z0-9]{27}"
        r"|\d{8,10}:AA[A-Za-z0-9_\-]{33}|AGE-SECRET-KEY-1[0-9A-Z]{58}"  # Telegram / age
        r")")),
    ("api_key", re.compile(r"(?:AccountKey|SharedAccessKey)=([A-Za-z0-9+/]{40,}={0,2})")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
]
# "sk-" は単語の途中（task-, risk-）やケバブケースの名前にも現れるので、数字の数でも確かめる。
OPENAI_KEY_RE = re.compile(r"(?<![A-Za-z0-9])sk-(?:proj-)?[A-Za-z0-9_\-]{32,}")
AUTH_HEADER_RE = re.compile(
    r"(?i)\b(?:authorization[\"']?[ \t]*[:=][ \t]*[\"'`]?(?:(basic)|bearer|token|apikey)|bearer)"
    r"[ \t]+([A-Za-z0-9+/=_\-.~]{16,})")

KEY_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
KEY_END_RE = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
KEY_BODY_RE = re.compile(r"(?:(?:\s|\\[nr])*[A-Za-z0-9+/=]{16,})*")

# 値が本物の認証情報かどうかを見分けるための除外。型名・変数・置き場所・見本の値。
NOT_SECRET_RE = re.compile(
    r"(?i)^(?:"
    r"[*x.\-_#?]+$|<|\(|\[|\{|\$[({a-z_]|%[\w.({]|:[a-z_]\w*$|@[a-z_]\w*$|&[a-z_]\w*$|#\{"
    r"|!(?:vault|ref|sub|getatt|secret|env)\b"
    r"|(?:https?|ftp|file|s3|gs|arn|vault|op|ssm|env|projects|data)[:/]|[./~]|[a-z]:\\"
    r"|(?:required|nullable|sometimes|string|confirmed|min|max|len|length)[|:]"
    r"|(?:your|my|new|old|test|testing|demo|sample|example|dummy|fake|mock|foo|bar|baz|hoge|fuga|piyo"
    r"|passw(?:or)?d|passwd|passwords?|pass|pwd|pw|passphrase|secret|s3cret|p[@a]ssw[0o]rd|token|admin|root"
    r"|user(?:name)?|guest|default|changeme|changeit|letmein|welcome|redacted|placeholder|insecure|super"
    r"|insert|replace|enter|todo|tbd|none|null|nil|undefined|true|false|optional|number|boolean"
    r"|integer|object|array|function|return|await|async|process|self|this|config|env|ctx|req|args)"
    r"(?:[\W_\d]|$)"
    r"|django-insecure|change[_\-]?(?:me|this|it)|hunter2$|qwerty|abc\d{0,6}$|abcd?1234|asdf"
    # 暗号・型・規格の名前（「パスワードは SHA256 で」）
    r"|(?:sha|md|aes|rsa|hs|rs|es|ps|base|utf|u?int|float|bytes|pkcs|bip|erc|eip|argon|pbkdf|bcrypt|scrypt"
    r"|oauth|auth|tls|ed|secp|ipv|crc|hmac|totp|socksv?|x)[_\-]?\d{1,5}(?:[a-z]{0,3}\d?|[_\-][a-z0-9]{1,8}|\(\d*\))*$"
    r"|(?:hmac|pbkdf2|bcrypt|argon2\w*|scrypt|n?varchar2?|char|decimal)[_\-(]|(?:s3|k8s|ec2|1password|i18n|v\d+)\b"
    r"|0?12345678?9?0?$|(\w)\1+$"
    r"|0x[0-9a-f]{40}$"                     # ウォレットのアドレス（公開情報）
    r")|x{5,}|\*{3,}|\.{3}|EXAMPLE|0123456789|1234567890|123456789a|abcdef0?1|abc123|abcdefgh")
# 引用符のない値だけに使う。`getpass.getpass(`、`self.passwd[realm]`、`Foo::bar` など。
CODE_RE = re.compile(r"^[A-Za-z_]+\d{0,3}(?:\(|\[|->|::|\.[A-Za-z_])|^\w+(?:\.\w+)+\(|^\w+=|\)$|^\\")

_PW_KEY = (r"passw(?:or)?d|pass(?:phrase|code)|pwd|(?<![a-z])pw|(?<=[_\-])pass|(?<![a-z=])pass(?=[ \t]?[:=])"
           r"|パスワード|パスフレーズ|パスコード|暗証番号")
_TOKEN_KEY = (r"(?:api|auth|access|secret|private|encryption|signing|session|refresh|client|webhook|bot"
              r"|deploy|service)[_\-. ]?(?:secret|token|key)|(?:secret[_\-. ]?)?access[_\-. ]?key"
              r"|secret|token|(?:api|アクセス|シークレット|認証|秘密) ?(?:キー|トークン|鍵)"
              r"|シークレット|トークン")
CRED_RE = re.compile(
    r"(?i)(?:(?P<cli>--)?(?:(?P<pw>" + _PW_KEY + r")|(?P<token>" + _TOKEN_KEY + r")))"
    r"(?: ?\([^)\n]{1,20}\))?[\"'`*_\])】」]{0,3}"
    r"(?:[ \t]*(?::=|=>|->|={1,2}|[:→>|\t])[ \t]*|[ \t]*[はが][ \t]*|[ \t]+is[ \t]+|(?P<gap>[ \t]+)"
    # {"name": "DB_PASSWORD", "value": "..."} / name: DB_PASSWORD ⏎ value: ...
    r"|[\"']?\s*,?\s*[\"']?value[\"']?\s*[:=]\s*)"
    r"(?P<q>[\"'`「『]?)(?P<v>[!-~]{4,256})")
# パスワードが次の行に単独で書かれている形（メールの案内文に多い）
CRED_NEXT_LINE_RE = re.compile(
    r"(?im)^[^\n]{0,40}(?:パスワード|パスコード|password|(?<![a-z])pw)[^\nA-Za-z0-9]{0,8}\n"
    r"[ \t]*(?![\"'#/(<{\[@])([!-~]{8,64})[ \t]*$")
ID_PW_RE = re.compile(
    r"(?i)(?:(?:id|ユーザー?(?:名|id)?|アカウント|ログイン|user(?:name)?|login|mail|メール(?:アドレス)?)"
    r"[ \t]*[/・&と,][ \t]*(?:pass(?:word)?|pwd?|パスワード)|(?:basic|ベーシック) ?(?:認証|auth\w*))"
    r"[^\n!-~]{0,12}[:=]?[^\n!-~]{0,4}[!-~]{2,64}?[ \t]*[/:, ][ \t]*([!-~]{4,64})")
CLI_PW_RE = re.compile(
    r"(?:\bsshpass[ \t]+-p[ \t]*|\bmysql\w*\b[^\n|]{0,80}?[ \t]-p"
    r"|\b(?:curl|wget|http)\b[^\n|]{0,160}?[ \t](?:-u|--user)[ =]?[\"']?[^\s:\"']{1,64}:)[\"']?([!-~]{4,128})")


# Hardhat / Anvil / Ganache が公開している開発用の鍵（先頭 8 桁）。誰でも知っているので止めない。
PUBLIC_DEV_KEYS = frozenset((
    "ac0974be 59c6995e 5de4111a 7c852118 47e179ec 8b3a350c 92db14e4 4bbbf85c dbda1821 2a871d07 "
    "4f3edf98 6cbed15c 6370fd03 646f1ce2 add53f9a 395df67f e485d098 a453611d 829e924f b0057716"
).split())


def _is_public_dev_key(value):
    return re.match(r"(?:0x)?[0-9a-fA-F]{64}$", value) is not None and value[-64:-56].lower() in PUBLIC_DEV_KEYS


def _char_class(ch):
    return "d" if ch.isdigit() else "u" if ch.isupper() else "l" if ch.isalpha() else "s"


def looks_secret(value, kind="pw", quoted=False):
    """Does this value look like a live credential rather than a type, variable or sample?

    「パスワードは必要ありません」「password: string」「token = getToken()」を止めないための
    見極め。kind="token" は、長くて乱数らしいものだけを通す。
    """
    if len(value) < (6 if kind == "pw" else 16) or NOT_SECRET_RE.search(value) or _is_public_dev_key(value):
        return False
    if not quoted and CODE_RE.search(value):
        return False
    core = re.sub(r"[_\-.:/]", "", value)
    digits = sum(c.isdigit() for c in core)
    alphas = sum(c.isalpha() for c in core)
    if kind == "pw":
        if not alphas:  # 数字だけ。連番や同じ数字の並びは見本
            return digits == len(value) and len(set(core)) > 2 and core not in "9876543210987654321"
        if digits:
            return True
        return len(core) - alphas > 0 and len(core) >= 8 and core.lower() != core and core.upper() != core
    turns = sum(1 for a, b in zip(core, core[1:]) if _char_class(a) != _char_class(b))
    return (digits >= 2 and turns >= 4) or turns >= 0.45 * len(core) > 0


def _cut_value(raw, quote):
    """The credential itself, without the quotes and punctuation around it."""
    if quote in ("「", "『"):
        return raw
    if quote:
        # 閉じ引用符がなければ、空白を含む文章（"Enter your password"）
        return raw[:raw.index(quote)] if quote in raw else ""
    return re.split(r"[\"'`,;<>|]|&\w+=", raw)[0].rstrip(".,:;)]}")


def detect_secrets(text):
    found = []
    for m in KEY_BEGIN_RE.finditer(text):
        # ヘッダーだけ消して鍵の本体を残すと、漏えいを防いだことにならない。
        end = KEY_END_RE.search(text, m.end(), min(len(text), m.end() + 20000))
        stop = end.end() if end else KEY_BODY_RE.match(text, m.end()).end()
        found.append((m.start(), stop, "private_key"))
    for rule, pat in SECRET_PATTERNS:
        for m in pat.finditer(text):
            found.append((m.start(pat.groups), m.end(pat.groups), rule))
    for m in OPENAI_KEY_RE.finditer(text):
        if sum(c.isdigit() for c in m.group(0)) >= 3:
            found.append((m.start(), m.end(), "api_key"))
    for m in AUTH_HEADER_RE.finditer(text):
        if m.group(1) or looks_secret(m.group(2), "token"):
            found.append((m.start(2), m.end(2), "api_key"))
    return found


def detect_passwords(text):
    found = []
    m = CRED_RE.search(text)
    while m:
        quote, kind = m.group("q"), "pw" if m.group("pw") else "token"
        value, start = _cut_value(m.group("v"), quote), m.start("v")
        ok = looks_secret(value, kind, bool(quote))
        if ok and m.group("gap"):
            # 空白だけで区切られた値は、日本語のラベルかコマンドの引数のときだけ信じる
            ok = bool(m.group("cli")) or (not m.group(0)[0].isascii() and any(c.isdigit() for c in value))
        if ok:
            found.append((start, start + len(value), "password"))
        # 次の検索は値の途中から始める。`password=foo&token=...` の 2 つ目を見落とさないため。
        m = CRED_RE.search(text, start + (len(value) if ok else 0))
    for pat in (CRED_NEXT_LINE_RE, ID_PW_RE, CLI_PW_RE):
        for m in pat.finditer(text):
            value = _cut_value(m.group(1), "") if pat is not CRED_NEXT_LINE_RE else m.group(1)
            if looks_secret(value) and value[-1] not in ",;":
                found.append((m.start(1), m.start(1) + len(value), "password"))
    # 暗証番号は 4 桁から
    for m in re.finditer(r"(?:暗証番号|PIN(?:コード)?)[ \t]*(?:[:=]|は)[ \t]*(\d{4,8})(?!\d)", text):
        if len(set(m.group(1))) > 1 and m.group(1) not in "01234567890":
            found.append((m.start(1), m.end(1), "password"))
    return found


# --- URL に埋め込まれた認証情報

URL_USERINFO_RE = re.compile(
    r"(?i)(?<![a-z0-9+.\-])[a-z][a-z0-9+.\-]{1,20}://([^\s:/@\"'<>`]{0,64}):([^\s@/\"'<>`]{1,200})"
    r"@([^\s:/?#\"'<>`,;)\\]+)")
DEV_PASSWORD_RE = re.compile(
    r"(?i)^(?:pass(?:word|wd)?|passwd|pw|pwd|postgres(?:ql)?|mysql|maria|root|admin|user(?:name)?|test(?:ing)?"
    r"|secret|token|key|guest|redis|mongo(?:db)?|rabbitmq|minio(?:admin)?|dev(?:elop(?:er|ment)?)?|local|docker"
    r"|app|db|demo|sa|x+|[a-z])[\W_\d]{0,6}$")
SAMPLE_HOST_RE = re.compile(
    r"(?i)^(?:localhost|127\.|0\.0\.0\.0|\[|host$|hostname|host\.docker\.internal|(?:.*\.)?example(?:\.\w+)*$"
    r"|(?:.*\.)?(?:my|your)[\w\-]*\.\w+$|.*\.(?:test|invalid|localhost|example)$)")
HOOK_RE = re.compile(
    r"(?:hooks\.slack\.com/(?:services|workflows|triggers)/|join\.slack\.com/t/[\w\-]{1,60}/shared_invite/|discord(?:app)?\.com/api/(?:v\d+/)?webhooks/"
    r"|webhook\.office\.com/webhookb2/|outlook\.office(?:365)?\.com/webhook/|hooks\.zapier\.com/hooks/catch/"
    r"|hook\.[a-z0-9.]{0,12}make\.com/|api\.telegram\.org/bot|chat\.googleapis\.com/v1/spaces/"
    r"|maker\.ifttt\.com/trigger/[^/\s]{1,60}/with/key/)([^\s\"'<>`)|]{10,})")
RPC_KEY_RE = re.compile(
    r"(?i)(?:infura\.io/(?:ws/)?v3/|alchemy(?:api)?\.(?:com|io)/(?:[a-z]+/)?v\d/|quiknode\.pro/"
    r"|ankr\.com/(?:[a-z0-9_]+/){1,3}|blastapi\.io/|chainstack\.com/|getblock\.(?:io|us)/(?:[a-z]+/)?"
    r"|nodereal\.io/(?:ws/)?v1/|helius(?:-rpc)?\.(?:com|xyz)/[^\s\"']{0,20}api-key=|tenderly\.co/"
    r"|moralis[a-z\-]*\.(?:com|io)/)([A-Za-z0-9_\-]{20,})")
QUERY_SECRET_RE = re.compile(
    r"(?i)[?&;](?:amp;)?(?:x-amz-signature|x-amz-security-token|x-goog-signature|signature|sig|hmac"
    r"|(?:access|id|auth|refresh|csrf|session)?[_\-]?token|(?:api|access|secret|auth)?[_\-]?key|auth|jwt"
    r"|(?:client[_\-]?)?secret|passw(?:or)?d|pwd)=([^&\s\"'<>`#)|]{8,})")


def detect_url_secrets(text):
    found = []
    for m in URL_USERINFO_RE.finditer(text):
        user, password, host = m.groups()
        if NOT_SECRET_RE.search(password) or DEV_PASSWORD_RE.match(password) or password == user:
            continue
        strong = looks_secret(password, "pw", True) and len(password) >= 8
        if SAMPLE_HOST_RE.match(host) or (len(password) < 6) or ("." not in host and not strong):
            continue
        found.append((m.start(1), m.end(2), "secret_url"))
    for pat in (HOOK_RE, RPC_KEY_RE):
        for m in pat.finditer(text):
            value = m.group(1)
            if not re.search(r"(?i)x{4,}|0{6,}|your|\$|\{|\.\.\.|\*\*|example", value) and re.search(r"\d", value):
                found.append((m.start(1), m.end(1), "secret_url"))
    for m in QUERY_SECRET_RE.finditer(text):
        name = m.group(0).split("=", 1)[0].lower()
        kind = "pw" if re.search(r"passw|pwd", name) else "token"
        if looks_secret(m.group(1), kind, True):
            found.append((m.start(1), m.end(1), "secret_url"))
    return found


# --- 暗号資産ウォレット

HEX64_RE = re.compile(r"(?<![0-9A-Za-z])(?:0x)?[0-9a-fA-F]{64}(?![0-9A-Za-z])")
# 64 桁の 16 進数はトランザクションやブロックのハッシュでもあるので、鍵だと分かる語を求める。
WALLET_HINT_RE = re.compile(
    r"(?i)(?:priv(?:ate)?[_\- ]?keys?|secret[_\- ]?keys?|(?:signer|deployer|owner|wallet|minter|relayer|admin)"
    r"[_\- ]?(?:private[_\- ]?)?keys?|(?<![a-z])[ps]k\b|accounts?[\"']?\s*[:=]\s*\[|秘密鍵|プライベートキー)[^\n]{0,40}$")
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B58_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:5[%s]{50}|[KL][%s]{51}|[xyzt]prv[%s]{107})(?![A-Za-z0-9])" % (B58, B58, B58))
SOLANA_KEY_RE = re.compile(
    r"(?i)(?:private|secret|keypair|秘密鍵|phantom)[^\n]{0,40}?((?<![a-z0-9])(?-i:[%s]{86,88})(?![a-z0-9])"
    r"|\[(?:\s*\d{1,3}\s*,){63}\s*\d{1,3}\s*\])" % B58)
SEED_RE = re.compile(
    r"(?i)(?:mnemonic|(?:seed|recovery|secret)[ _\-]?(?:recovery[ _\-]?)?(?:phrase|words?)"
    r"|シードフレーズ|ニーモニック|リカバリー?フレーズ|復元フレーズ)"
    r"[^\n]{0,30}?\s*[\"'`「:=\s]((?-i:(?:(?:\d{1,2}[.):]?\s*)?[a-z]{3,8}[\s,]+){11,23}(?:\d{1,2}[.):]?\s*)?[a-z]{3,8}))(?![a-z])")
# BIP39 の単語表に無い基本語。これが混じっていれば、ただの英文。
NOT_SEED_WORDS = frozenset("the and for with your from are was has not but their which".split())


def base58check_ok(s):
    """Bitcoin の WIF / 拡張秘密鍵に埋め込まれたチェックサムを検証する"""
    import hashlib
    n = 0
    for ch in s:
        n = n * 58 + B58.index(ch)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4] == raw[-4:]


def detect_wallets(text):
    found = []
    previous = None  # 鍵を並べた配列では、2 つ目以降に手がかりの語がない
    for m in HEX64_RE.finditer(text):
        digits = m.group(0)[-64:].lower()
        chained = previous is not None and re.match(r"[\"',\s\[\]]{1,12}$", text[previous:m.start()])
        if chained or WALLET_HINT_RE.search(text[max(0, m.start() - 80):m.start()]):
            previous = m.end()
            if not _is_public_dev_key(m.group(0)) and len(set(digits)) >= 8 and "0123456789abcdef" not in digits:
                found.append((m.start(), m.end(), "wallet_key"))
    for m in B58_KEY_RE.finditer(text):
        if base58check_ok(m.group(0)):
            found.append((m.start(), m.end(), "wallet_key"))
    for m in SOLANA_KEY_RE.finditer(text):
        found.append((m.start(1), m.end(1), "wallet_key"))
    for m in SEED_RE.finditer(text):
        words = re.findall(r"[a-z]+", m.group(1))
        # 本物はほぼ重複しない。"test test ... junk" のような公開の見本はここで落ちる。
        if (len(set(words[:12])) >= 10 and not NOT_SEED_WORDS.intersection(words)
                and " ".join(words[:3]) not in ("myth like bonus", "candy maple cake")):
            found.append((m.start(1), m.end(1), "wallet_key"))
    return found


# ------------------------------------------------ detectors: personal data

# 左端を固定しないと、長い 16 進数や Base64 の貼り付けで計算量が長さの 2 乗になり、
# フックが時間切れになって検査なしで送信されてしまう。
EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}")
# スマートコントラクトのバイトコードやハッシュの途中にある数字の並びは、番号ではない。
_NOT_HEX_L, _NOT_HEX_R = r"(?<![0-9a-fA-F][a-fA-F])", r"(?![a-fA-F][0-9a-fA-F])"
PHONE_RE = re.compile(r"(?<![0-9\-+])" + _NOT_HEX_L + r"(?:\+81[ \-]?\d{1,4}|0\d{1,4})[ \-]?\d{1,4}[ \-]?\d{3,4}(?![0-9\-])" + _NOT_HEX_R)
DIGITS12_RE = re.compile(r"(?<![0-9A-Za-z])\d{4}[ \-]?\d{4}[ \-]?\d{4}(?![0-9A-Za-z])")
CARD_RE = re.compile(r"(?<![0-9\-])" + _NOT_HEX_L + r"(?:\d[ \-]?){12,18}\d(?![0-9\-])" + _NOT_HEX_R)
POSTAL_RE = re.compile(r"〒\s*[0-9]{3}[\-‐ー－−]?[0-9]{4}")
# 番地部分。"1-2-3" / "1丁目2番3号" / "2丁目4-9" のいずれにも当たる。
_BANCHI = (r"[0-9]{1,4}(?:(?:[\-ー－−‐]|丁目|番地の?|番|号)[0-9]{1,4}){1,3}"
           r"(?:号室|号|番地|番)?"
           # 建物名と部屋番号
           r"(?: ?[一-鿿ぁ-んァ-ヶーA-Za-z0-9・]{1,20}(?:ビル(?:ディング)?|マンション|ハイツ|荘|タワー|コーポ|レジデンス|プラザ|アパート|館|棟)"
           r"(?: ?[A-Za-z]?[0-9]{1,4}(?:号室|階|[FfＦ])?)?)?")
# 市区町村と番地の間に置ける文字。ひらがなを外すことで「横浜市西区の店舗1-2」の
# ように助詞をまたぐ誤検知を落とす。
_ADDR_MID = r"[一-鿿ァ-ヶー]"

# 都道府県から始まる完全形（郡部・カタカナ地名も含む）
ADDRESS_RE = re.compile(
    r"[一-鿿]{2,5}[都道府県]" + _ADDR_MID + r"{0,20}[市区町村郡]"
    + _ADDR_MID + r"{0,20}" + _BANCHI
)
# 都道府県を省いた日常的な表記（「渋谷区神宮前1-2-3」）
ADDRESS_SHORT_RE = re.compile(
    r"(?:[一-鿿ァ-ヶー]{1,10}区|[一-鿿ァ-ヶー]{2,10}[市町村])"
    + _ADDR_MID + r"{0,20}" + _BANCHI
)
# 「地区1-2」のような、地名ではない語を短縮形から除く。
NOT_A_PLACE = frozenset(["地区", "学区", "選挙区", "管区", "街区", "特別区", "区", "市場"])

# 決済事業者が公開しているテスト番号。開発者が正当に貼り付けるので止めない。
TEST_CARDS = frozenset([
    "4242424242424242", "4111111111111111", "4012888888881881", "4000056655665556",
    "4917610000000000", "5555555555554444", "5105105105105100", "2223003122003222",
    "5200828282828210", "378282246310005", "371449635398431", "6011111111111117",
    "6011000990139424", "3530111333300000", "3566002020360505", "30569309025904",
    "38520000023237", "6200000000000005",
])
# フリーダイヤル・ナビダイヤル。企業の窓口番号であって個人の連絡先ではない。
TOLLFREE_PREFIXES = ("0120", "0800", "0570")
DIGITS7_RE = re.compile(r"(?<![0-9])\d{7}(?![0-9])")
PASSPORT_RE = re.compile(r"(?<![A-Z0-9])[A-Z]{2}\d{7}(?![A-Z0-9])")
BANK_KEYWORD_RE = re.compile(
    r"口座番号|振込先|支店番号|普通預金|当座預金|account number"
    r"|(?:支店|本店|営業部|銀行|信用金庫|信金|信用組合)[^\n]{0,16}(?:普通|当座)")
MYNUM_KEYWORD_RE = re.compile(r"マイナンバー|個人番号")
PASSPORT_KEYWORD_RE = re.compile(r"パスポート|旅券|passport")

ID_DOCUMENT_RES = [re.compile(p) for p in (
    r"在留[^\n]{0,24}?(?<![A-Z0-9])([A-Z]{2}[0-9]{8}[A-Z]{2})(?![A-Z0-9])",
    r"免許[^\n]{0,24}?(?<![0-9\-])([0-9]{12}|[0-9]{4}-[0-9]{4}-[0-9]{4})(?![0-9\-])",
    r"年金[^\n]{0,24}?(?<![0-9\-])([0-9]{4}-[0-9]{6})(?![0-9\-])",
    r"雇用保険[^\n]{0,24}?(?<![0-9\-])([0-9]{4}-[0-9]{6}-[0-9])(?![0-9\-])",
    r"(?:保険者番号|保険証)[^\n]{0,24}?(?<![0-9\-])([0-9]{8})(?![0-9\-])",
    r"住民票コード[^\n]{0,12}?(?<![0-9\-])([0-9]{11})(?![0-9\-])",
)]
CORP_NUMBER_RE = re.compile(
    r"(?<![A-Za-z0-9])T-?([0-9]-?[0-9]{4}-?[0-9]{4}-?[0-9]{4})(?![0-9])"
    r"|(?:法人番号|登録番号|インボイス|適格請求書)[^\n0-9]{0,20}([0-9]-?[0-9]{4}-?[0-9]{4}-?[0-9]{4})(?![0-9])")
_DATE = (r"(?:(?:(?:19|20)[0-9]{2}|(?:明治|大正|昭和|平成|令和|(?<![A-Za-z])[MTSHR]) ?(?:[0-9]{1,2}|元)) ?[年/\-.] ?"
         r"[0-9]{1,2} ?[月/\-.] ?[0-9]{1,2}日?|(?<![0-9])(?:19|20)[0-9]{6}(?![0-9]))")
BIRTH_RE = re.compile(
    r"(?i)(?:生年月日|誕生日|出生日|(?<![a-z])dob|date[ _]of[ _]birth|birth[_\- ]?(?:date|day))"
    r"(?: ?\([^)\n]{1,12}\))?[\"'`*_|\]]{0,3}[ \t]*(?:[:=,]|は)?[ \t]*[\"'`]?(" + _DATE + r")"
    r"|(" + _DATE + r") ?(?:生まれ|生(?![年成産存]))")


def luhn_ok(digits):
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def mynumber_check_ok(digits):
    """Japanese My Number (個人番号) check-digit validation."""
    if len(digits) != 12:
        return False
    if len(set(digits)) == 1:
        # 12桁の同一数字は重みづけ和が偶然一致するだけで、誰の番号でもない。
        # 埋め草・ゼロ詰めレコード・ダンプに頻出する。
        return False
    body = [int(c) for c in digits[:11]]
    total = 0
    for n in range(1, 12):
        q = n + 1 if n <= 6 else n - 5
        total += body[11 - n] * q
    r = total % 11
    return int(digits[11]) == (0 if r <= 1 else 11 - r)


def corporate_check_ok(digits):
    """Japanese corporate number (法人番号) check-digit validation."""
    if len(digits) != 13 or len(set(digits)) == 1:
        return False
    total = sum(int(c) * (1 if i % 2 == 0 else 2) for i, c in enumerate(reversed(digits[1:])))
    return int(digits[0]) == 9 - total % 9


def dummy_date(s):
    """1990-01-01 のような、見本として書かれる日付"""
    return re.search(r"(?:年|[/\-.]) ?0?1 ?(?:月|[/\-.]) ?0?1日?$|(?:19|20)[0-9]{2}0101$", s) is not None


def detect_personal(text):
    found = []

    for m in EMAIL_RE.finditer(text):
        if not m.group(0).startswith("git@"):  # git@github.com:owner/repo.git
            found.append((m.start(), m.end(), "email"))

    for m in PHONE_RE.finditer(text):
        raw = m.group(0)
        d = re.sub(r"\D", "", raw)
        if raw.startswith("+81"):
            d = "0" + d[2:]
        if d.startswith(TOLLFREE_PREFIXES):
            continue  # 企業の窓口番号は個人の連絡先ではない
        if len(d) in (10, 11) and d.startswith("0"):
            found.append((m.start(), m.end(), "phone"))

    has_mynum_kw = bool(MYNUM_KEYWORD_RE.search(text))
    for m in DIGITS12_RE.finditer(text):
        d = re.sub(r"\D", "", m.group(0))
        if len(set(d)) == 1:
            continue  # 111111111111 のような埋め草はキーワードがあっても番号ではない
        if has_mynum_kw or mynumber_check_ok(d):
            found.append((m.start(), m.end(), "my_number"))

    for m in CARD_RE.finditer(text):
        d = re.sub(r"\D", "", m.group(0))
        if d in TEST_CARDS:
            continue  # 決済事業者の公開テスト番号は正当な貼り付け
        if len(d) == 13 and d[:2] in ("45", "49") and sum(int(c) * (3 if i % 2 else 1) for i, c in enumerate(d)) % 10 == 0:
            continue  # JAN コード（商品のバーコード）
        if len(d) in (13, 14, 15, 16, 19) and d[0] in "23456" and luhn_ok(d):
            found.append((m.start(), m.end(), "credit_card"))

    for m in POSTAL_RE.finditer(text):
        found.append((m.start(), m.end(), "postal"))

    for m in ADDRESS_RE.finditer(text):
        found.append((m.start(), m.end(), "address"))

    for m in ADDRESS_SHORT_RE.finditer(text):
        head = re.match(r"[^市区町村]*[市区町村]", m.group(0)).group(0)
        if head not in NOT_A_PLACE:
            found.append((m.start(), m.end(), "address"))

    if BANK_KEYWORD_RE.search(text):
        for m in DIGITS7_RE.finditer(text):
            found.append((m.start(), m.end(), "bank_account"))
    # ゆうちょ銀行の記号・番号
    for m in re.finditer(r"記号[^\n0-9]{0,4}([0-9]{5})[^0-9]{0,6}番号[^\n0-9]{0,4}([0-9]{6,8})(?![0-9])", text):
        found += [(m.start(g), m.end(g), "bank_account") for g in (1, 2)]

    if PASSPORT_KEYWORD_RE.search(text):
        for m in PASSPORT_RE.finditer(text):
            found.append((m.start(), m.end(), "passport"))

    for pat in ID_DOCUMENT_RES:
        for m in pat.finditer(text):
            if len(set(re.sub(r"\D", "", m.group(1)))) > 2:
                found.append((m.start(1), m.end(1), "id_document"))

    for m in CORP_NUMBER_RE.finditer(text):
        g = 1 if m.group(1) else 2
        d = re.sub(r"\D", "", m.group(g))
        start = m.start() if g == 1 else m.start(2)
        if g == 2 and text[start - 1:start] == "T":
            g, start = 1, start - 1
        if len(set(d)) > 1 and d not in ("1234567890123", "0123456789012"):
            # T 番号は個人事業主にも振られ、その場合は検査数字がない
            if g == 1 or corporate_check_ok(d):
                found.append((start, m.end(), "corporate_number"))

    for m in BIRTH_RE.finditer(text):
        g = 1 if m.group(1) else 2
        if not dummy_date(m.group(g)):
            found.append((m.start(g), m.end(g), "birthdate"))

    return found


# --- 機密表示

_STRONG_MARK = r"(?:社外秘|極秘|部外秘|関係者外秘|厳秘|丸秘|マル秘|社内限り?|社内限定|関係者限り?)"
_MARK = r"(?:" + _STRONG_MARK + r"|取扱注意|機密(?:情報|文書|扱い)?)"
_MARK_EN = r"(?:(?:strictly |highly |company |proprietary (?:and|&) )?confidential|internal use only|top secret)"
CONFIDENTIAL_RES = [
    re.compile(r"[【\[〔《] ?(?:" + _MARK + r"(?:資料|書類)?|(?i:" + _MARK_EN + r"))"
               r"(?: ?[・/,、][^\n】\]〕》]{1,16})? ?[】〕》]"),
    re.compile(r"[\[<(] ?" + _STRONG_MARK + r"(?:資料|書類|文書|情報)? ?[\]>)]"),
    re.compile(r"[※★■◆●] ?" + _STRONG_MARK + r"(?![のをがはにとでもや])"),
    re.compile(r"^[ \t*>\-]*(?:" + _STRONG_MARK + r"|取扱注意|機密文書|(?i:" + _MARK_EN + r"))[ \t*]*$", re.M),
    re.compile(r"^[ \t*>]*(?:社外秘|極秘|部外秘)[ \t:/]+(?=[^\s])", re.M),
    re.compile(r"(?:本|この|当)(?:資料|書類|書|文書|メール|ファイル|ページ|ドキュメント|スライド|内容)(?:は|には|の内容は)"
               r"[^。\n]{0,20}?(?:社外秘|極秘|部外秘|機密|関係者限り|転送禁止)(?!(?:情報|文書)?(?:では?な|ではあり|レベル))"),
    re.compile(r"社外秘(?:です|のため|につき|なので|扱い(?:です|で|の))"),
    re.compile(r"(?i)this (?:document|presentation|deck|material|report|file|page) (?:is|contains)"
               r"[^.\n]{0,30}?confidential"),
]
# PUBLIC / INTERNAL / CONFIDENTIAL や「公開・社外秘・極秘」と並ぶのは、区分の一覧
_LEVEL_WORDS = re.compile(
    r"(?i)\b(?:public|internal|private|restricted|secret|unclassified)\b|公開|一般|社外秘|極秘|機密")


def detect_confidential(text):
    found = []
    for pat in CONFIDENTIAL_RES:
        for m in pat.finditer(text):
            before = text[max(0, m.start() - 80):m.start()].rsplit("\n", 2)[-2:-1]
            after = text[m.end():m.end() + 80].split("\n", 2)[1:2]
            if any(len(x.strip()) < 24 and _LEVEL_WORDS.search(x) for x in before + after):
                continue
            found.append((m.start(), m.end(), "confidential"))
    return found


# ------------------------------------------- detectors: people and companies

KJ = "一-鿿㐀-䶿豈-﫿々ヶ"   # 漢字（文字クラスの中で使う）
KT = "ァ-ヴー"               # カタカナ
NM = KJ + KT + "A-Za-z0-9&・"  # 社名に使う文字（ひらがなは助詞と区別できないので別に扱う）

# 異体字は常用の字形にそろえてから比べる（髙橋 = 高橋、齋藤 = 斎藤）。1 文字対 1 文字。
VARIANTS = str.maketrans(
    "髙﨑嵜濵濱澤邊邉齋齊斉廣國學櫻嶋嶌瀨德惠眞榮龍藏條豐會圓寬靜彌壽實寶讓應關鐵與萬瀧嶽峯冨ヶヵ",
    "高崎崎浜浜沢辺辺斎斎斎広国学桜島島瀬徳恵真栄竜蔵条豊会円寛静弥寿実宝譲応関鉄与万滝岳峰富ケカ")

SURNAMES = frozenset((
    "佐藤 鈴木 高橋 田中 伊藤 渡辺 山本 中村 小林 加藤 吉田 山田 佐々木 山口 松本 "
    "大和田 宇佐美 日比野 二階堂 御手洗 大河内 海老原 海老名 小久保 加賀谷 曽我部 喜多村 多田野 日下部 宇都宮 "
    "阿久津 伊集院 小田島 波多野 八重樫 小山田 三田村 仲宗根 与那嶺 新垣 知念 島袋 山城 椎名 真鍋 涌井 猪瀬 "
    "梅津 江頭 遠山 大庭 小畑 鹿島 勝又 百瀬 "
    "井上 木村 斎藤 清水 山崎 阿部 池田 橋本 山下 石川 中島 前田 藤田 後藤 小川 "
    "岡田 村上 長谷川 近藤 石井 坂本 遠藤 藤井 青木 福田 三浦 西村 藤原 太田 松田 "
    "原田 岡本 中野 中川 小野 田村 竹内 金子 中山 和田 石田 工藤 上田 森田 酒井 "
    "横山 柴田 宮崎 宮本 内田 高木 谷口 安藤 丸山 今井 大野 高田 菅原 河野 武田 "
    "藤本 上野 杉山 千葉 村田 増田 小島 小山 大塚 平野 久保 渡部 松井 菊地 岩崎 "
    "松尾 佐野 木下 野口 野村 新井 菊池 古川 杉本 島田 市川 桜井 高野 水野 小松 "
    "山内 西田 大西 浜田 菅野 北村 安田 吉川 川口 飯田 五十嵐 平田 本田 中田 久保田 "
    "服部 岩田 土屋 川崎 福島 樋口 秋山 田口 永井 山中 中西 吉村 川上 石原 大橋 "
    "松岡 馬場 浅野 荒木 大久保 野田 小沢 田辺 川村 星野 熊谷 黒田 尾崎 望月 永田 "
    "松村 内藤 西山 大谷 平井 大島 岩本 早川 本間 片山 横田 岡崎 荒井 大石 鎌田 "
    "成田 宮田 小田 石橋 篠原 須藤 河合 大沢 小西 高山 栗原 伊東 松原 三宅 福井 "
    "大森 奥村 内山 片岡 松永 桑原 関口 北川 奥田 富田 古賀 八木 吉野 中沢 上原 "
    "今村 武藤 本多 青山 白石 大川 小原 田島 堀内 萩原 須田 西尾 三好 児玉 榎本 "
    "岡村 坂口 小池 吉岡 森本 矢野 広瀬 松下 松浦 天野 川端 大竹 相沢 堀江 堀口 "
    "飯塚 土井 江口 川島 小泉 沢田 根本 石黒 児島 竹田 山岸 永野 西川 西岡 西野 "
    "東山 南部 北野 中原 中尾 中井 松崎 松山 松野 村井 村山 森山 森下 森川 安部 "
    "安達 安井 荒川 有馬 飯島 池上 石塚 石崎 板垣 市原 稲垣 稲葉 今野 岩井 岩瀬 "
    "岩下 上村 植田 植木 臼井 梅田 梅原 浦田 江藤 大内 大木 大城 大田 大山 岡部 "
    "小倉 小笠原 小田切 落合 加納 角田 柏木 金井 金沢 金田 神谷 亀井 川田 川原 河村 "
    "川野 神田 岸本 北原 木内 木原 桐生 草野 窪田 倉田 黒川 黒木 桑田 小暮 児山 "
    "小森 小柳 近江 酒田 坂井 坂田 佐久間 桜田 笹川 佐竹 佐伯 塩田 志村 島崎 島村 "
    "下田 庄司 白井 杉田 杉浦 杉原 鈴村 関根 千田 染谷 高井 高岡 高島 高瀬 高原 "
    "滝沢 滝川 竹中 竹村 立花 田代 田上 田川 田畑 谷川 谷本 玉井 田原 塚本 塚田 "
    "津田 土田 堤下 寺田 寺島 戸田 豊田 永瀬 長尾 長田 長野 永山 名取 二宮 西沢 "
    "西本 丹羽 沼田 根岸 野上 野崎 野中 橋口 長谷部 畠山 花田 浜口 早坂 林田 原口 "
    "日高 平川 平山 平松 広田 深沢 福永 福岡 福原 福本 藤川 藤沢 藤村 藤森 古田 "
    "古谷 細川 細田 堀田 本郷 前川 前原 牧野 町田 松沢 丸尾 三上 三木 三谷 水谷 "
    "水上 溝口 宮内 宮川 宮城 宮沢 宮下 宮原 村松 村瀬 室井 目黒 茂木 森岡 森谷 "
    "安川 柳沢 柳田 山県 山形 山根 山岡 山川 湯浅 横井 横尾 横川 吉井 吉沢 吉原 "
    "吉本 米田 若林 若松 渡会 相原 相川 会田 赤松 秋元 秋田 浅井 朝倉 芦田 "
    "東海林 尾形 緒方 川瀬 河原 倉持 栗田 小出 小谷 小玉 小寺 佐川 坂上 鮫島 重松 "
    "篠田 芝田 島本 清野 仲田 長岡 中谷 永島 成瀬 新田 西原 額賀 能登 萩野 羽田 "
    "浜野 速水 番場 藤野 船越 逸見 槙野 増井 松川 三輪 向井 森永 諸星 門田 八代 "
    "矢島 梁川 横溝 吉永 和久井 渡瀬 岡野 入江 笠井 大村 大槻 大場 相馬 井口 浅田 "
    "竹下 内海 笠原 竹本 手塚 比嘉 堀川 北島 白川 宇野 篠崎 大崎 奥山 多田 浜崎 "
    "園田 甲斐 長沢 片桐 及川 梶原 金城 松島 野沢 下村 富永 黒沢 三島 長島 宮島 "
    "川本 小野寺 足立 小坂 瀬戸 大原 藤岡 石山 平岡 稲田 青柳 筒井 奥野 荻野 山村 "
    "日野 出口 中本 渋谷 新谷 越智 高松 武井 榊原 徳田 大平 畑中 鶴田 徳永 水口 "
    "仲畑 米長 豊島 伊達 羽生 三村 大井 東野 高津 大林 金丸 深田 米沢 土橋 神崎 "
    "織田 三瓶 塩谷 城戸 潮田 丸谷 高嶺 城内 川尻 小渕 北見 戸塚 久田 玉城 清田 "
    "元木 清原 三枝 三田 野坂 柘植 神尾 錦織 種田 三原 富沢 小関 池谷 薬師寺 御船 "
    "鍋島 吹田 梅沢 西郷 小椋 西崎 佐橋 網谷 塩尻 金村 金山 富山 毛利 河本 一柳 "
    "佐倉 香川 上谷 鳥海 岩上 藤間 鹿野 秋谷 新川 谷沢 神原 深山 雨宮 蒲生 十河 "
    "土肥 平塚 伊佐 平良 河田 金森 海部 大畑 砂山 金本 江原 大泉 滝野 三井 藤山 "
    "上山 小村 楠瀬 今橋 鳥越 石渡 大里 明石 小園 藤波 坂下 佐田 皆川 阪上 清家 "
    "垂水 笹谷 辻本 桐谷 木幡 仁平 一色 柴崎 亀山 夏目 寺内 川辺 徳島 逢坂 古木 "
    "柿沢 早田 荻原 山野 猪俣 泉川 川畑 阪本 黒崎 池内 浅川 勝田 丸橋 高沢 今里 "
    "岩谷 中里 深津 曽田 関本 多賀 高畑 相楽 板橋 渋沢 赤尾 平沼 村岡 米山 永吉 "
    "高根 木田 三橋 高村 須賀 赤木 大畠 陣内 浜島 小田原 上里 若杉 角川 野末 北沢 "
    "井関 "
).split())

GIVEN_HEAD = frozenset(
    "美一和真光正秀千義友智由雅清文幸利良英勝知忠春優明昌芳信俊隆康裕泰佳麻孝里直政安三博敏彩実理"
    "久昭有弘貴武重未祐愛晴吉広尚静香好秋結茂珠咲紗喜貞浩夏健玲成克小嘉沙夕保公宗洋善宏悠茉高花仁"
    "輝奈梨朝大志長寿紀治陽菜恵弥綾莉七麗豊元純史道桃憲伸早栄徳礼章瑞百邦聖竜国杏勇朋朱万海哲紫李"
    "富靖琴照星佐亜佑初雄定晃恭詩達雪亮歩心守采賢彰圭恒繁水瑠絢藍奏金郁修辰涼晶淳寛常唯璃満敬典天"
    "華拓桜松啓南充萌祥柚兼舞鈴絵深風翔望留敦永遥樹将音青梅聡澄衣歌夢季京誠伊鉄虹来笑基卓果竹淑慶"
    "新睦依八摩時景紋瑛晏悦盛通則羽幹波房藤冬謙太砂弓外若周翠江福玉行葵可葉逸泉怜延牧紅民菊桂惟東"
    "二家順蒼映颯頼五宣篤織崇平加磨年冴碧紘令枝繭益為力米十庄多律剛温規楓芽汐琉鶴蘭素征生峰那吏見"
    "末耕育飛氏希流妃憂凛旭亀乙白範柊建寅穂稀遼立虎慎種思六諒叶君名斎親暁徹顕欣匡円左昇渚帆市作綱"
    "伝節稔扇享伶湖瞳響宇祈彦兵要禎玄園透厚助与又凌琢澪詠梓教功月丈稚芙林古増陸省倖研薫妙乃世柳能"
    "慈次緑胡潮亨潤駿人架観岳源滋暢熊北沢半浅晋幾宙姫暖恋資登捷")

GIVEN_TAIL = frozenset(
    "子一美雄夫治恵男江枝二奈生三香彦吉之代樹司平明人乃幸也郎紀花次絵菜蔵太実里夏弘和穂世志久華希"
    "佳行音光弥那衣義史葉月昭介信良加文宏春海帆正輝作助南貴重英哉未利則造喜水博広保理成織栄歩央吾"
    "季紗己沙徳梨孝晴浩果緒依巳真朗歌波羽咲洋勝斗章秀松山典市仁裕風見彩敏道隆莉由映野望七弓康羅桜"
    "輔芳湖俊可佐雅永政鈴星耶珠秋憲好大璃士寿夢妃麻優伸来雪澄衛知有八友麗矢直苗祐空葵都馬翔李慧範"
    "忠心蘭純清結悦昌賀萌村斎琴六砂笑聖武嘉峰深姫智嗣愛佑亜晃稀瑛長泉寧紅霞寛臣杏登以渚架楓祈陽堂"
    "彰盛巴芽景甫克舟鶴瀬瑠夕奏規泰基虹汰年朝房礼凛安川郁茂充庵園温圭流詠早叶穏雲石軒児冬摘岐茉唯"
    "誉綱楽城丸民記通宣胡悠怜伊邦々磨雨草留悟魅舞国虎親高琉柚恩元善亮矩貞玲女玖定侑恭桂")

GIVEN_TAIL3 = frozenset("郎子助美江男雄夫香恵里枝代奈朗衛治絵介吉次理太乃丞加紀菜志蔵花二実世輔松彦三緒人記作")

GIVEN_ONE = frozenset(
    "翔誠健剛茜葵楓蓮樹陸翼匠巧拓駿隼瞬潤淳純順諒涼亮遼瞭稜凌凛怜玲零黎澪蘭瑠璃翠碧蒼藍瑛彰晶晃昭"
    "暁聡智哲徹敏敦篤毅猛豪勇勲功勝昇進茂繁豊稔実薫馨歩渉航洋浩博裕寛弘宏洸湊渚凪梓梢桃杏栞紬圭慶"
    "慧恵恭匡忠忍司仁傑尊武修治正直努勉衛要律優悠侑祐佑遥遙陽耀輝煌明愛彩綾絢萌雛雅靖康泰譲誉貴賢"
    "謙諭卓啓喬堅壮奏奨孝宙寧将峻崇巌恒悟惇慎憲旬昂昌晋晟暉朔朗柾洵滋漣烈燎爽玄琢琉瑞瑶甫真睦瞳穣"
    "竜章笙紘結聖肇脩舞芽莉菫蓉虎蛍訓貫赳輔透逸郁醇雫響頌顕颯魁鮎鴻麗隆学力基")

NOT_GIVEN = frozenset((
    "公園 市長 市民 平野 温泉 国道 鉄道 観光 行政 親子 洋行 作成 修正 実行 生成 "
    "来月 来年 名義 生年 新規 保留 希望 要望 理由 結果 良好 安定 成長 平和 将来 "
    "時代 世代 京都 国民 大臣 元年 年代 通信 通知 通行 直通 直結 延長 増加 増大 "
    "水平 水道 音楽 文章 作文 優勝 大国 大雪 大雨 大丈夫 一人 二人 三人 一月 二月 "
    "三月 五月 六月 七月 八月 十月 一定 一緒 一流 三男 長男 次男 長女 次女 二女 "
    "三女 知人 友人 青年 成人 新人 恋愛 育児 育成 健保 保有 公有 国有 公定 規定 "
    "規則 登記 登山 陸行 直行 飛行 流行 平行 歩行 高架 大綱 海洋 金利 文通 重大 "
    "高次 結成 繁栄 伝来 充実 修理 建国 留保 留年 伝道 暖房 年月 平定 永年 歌舞 "
    "新造 多彩 元来 有利 広範 多大 明朗 盛大 国歌 南国 温水 広々 親愛 年長 天文 "
    "洋風 万国 北国 公安 古代 英文 正規 正直 明治 大正 昭和 平成 令和 公明 安心 "
    "永久 "
).split())
# 1 文字の苗字は、空白で区切られているか、後ろに様・氏・役職が付くときだけ扱う。
SURNAMES_ONE = frozenset("林森原南西岸堀関辻谷泉菅星岡堤柳桂榊東北島畑沖牧李金朴王陳張劉楊黄周呉")
NOT_NAMES = frozenset((
    "大西洋 大島紬 高野聖 高野連 長岡京市 日野春 伊藤忠 "
    # 見本によく使われる名前
    "山田一郎 山田次郎 鈴木一郎 鈴木次郎 田中一郎 田中次郎 佐藤一郎 佐藤次郎 "
    # 歴史上の人物
    "織田信長 石田三成 藤原道長 菅原道真 坂本竜馬 西郷隆盛 大久保利通 伊藤博文 渋沢栄一 津田梅子 野口英世 樋口一葉 "
    "宮沢賢治 川端康成 三島由紀夫 島崎藤村 中島敦 坂口安吾 高村光太郎 二宮金次郎 近藤勇 斎藤道三 竹中半兵衛 浅井長政 "
    "加藤清正 福島正則 吉田茂 松下幸之助 本田宗一郎"
).split())
# 氏名の直前に区切りなしで付く語の末尾（営業部高橋…、代表取締役高橋…、担当高橋…）
BEFORE_NAME = frozenset("部課係室役長社者師員当店局所事任会院校組科班士名先方表")

# 名前の前に区切りなしで付く語（来週架空商事に…、本日高橋恵介さんと…）。名前には含めない。
LEAD_WORDS = frozenset((
    "今回 今日 今週 今月 今朝 今年 来週 来月 来年 先日 先週 先月 昨日 昨年 明日 本日 次回 前回 現在 以前 最近 当時 毎週 同僚 友人 知人 "
    "上司 部下 後輩 先輩 原告 被告 新規 既存 退職 入社 同席 出席 欠席 参加 訪問 面談 監修 執筆 著者 株主 顧客 先方 当社 弊社 御社 貴社"
).split())

TITLES = (r"(?:代表取締役(?:社長|会長)?|取締役|執行役員|副社長|社長|副会長|会長|専務|常務|本部長|部長|次長|課長|係長|主任"
          r"|室長|局長|マネー?ジャー|ディレクター|リーダー|CEO|CTO|CFO|COO|CMO|CISO|弁護士|税理士|会計士|弁理士"
          r"|司法書士|社労士|先生|教授|医師)")
_NAME_TAIL = re.compile(
    r"(?:様方?|氏|殿|君|さん|さま|くん|ちゃん|代表|監督|選手|名義|他|著|訳|作|談|記|作成|担当|提出|確認|承認|宛)?(?:" + TITLES + r")?$")
_HAN_RUN = re.compile("[" + KJ + "]{3,}")
_SPACED_NAME = re.compile(
    "(?<![" + KJ + "])([" + KJ + "]{1,3})(?= ([" + KJ + "]{1,5})(?![" + KJ + "]))")
_TITLE = re.compile(TITLES)
_SAMA = re.compile(r"(?<!様) ?(?:様方?(?![式子々相態体性化似]|の(?:パターン|デバイス|構造|症状|質感|模様|文字|物質))|さま(?!ざま)|殿(?![下堂様])|氏(?![名族神子]))")
_LAST_TOKEN = re.compile(
    "(?:([" + KJ + "]{1,12})|([" + KT + "・]{2,24})|([A-Z][A-Za-z0-9&.\\-]{1,30}(?: [A-Z][A-Za-z0-9&.\\-]{1,30}){0,2}))\\Z")
_MAIL_NAME = re.compile(
    r"([A-Z][A-Za-z'\-]+(?: [A-Z][A-Za-z'.\-]*){1,2})\"? ?<"
    r"(?=[^\s<>@]+@[^\s<>@]+>)(?![^\s<>@]*no-?reply|[^\s<>]*@(?:example|test|invalid|localhost)\.)")
# ローマ字の氏名。短い苗字（Mori、Goto、Ono など）は英単語と重なるので入れない。
ROMAJI_SURNAMES = frozenset((
    "sato suzuki takahashi tanaka watanabe yamamoto nakamura kobayashi yoshida yamada sasaki yamaguchi matsumoto inoue kimura "
    "hayashi shimizu yamazaki yamasaki ikeda hashimoto yamashita ishikawa nakajima nakashima maeda fujita ogawa okada hasegawa "
    "murakami kondo ishii sakamoto endoh fujii fukuda miura nishimura fujiwara matsuda nakagawa harada takeuchi kaneko nakayama "
    "ishida morita sakai yokoyama miyazaki miyamoto uchida takagi taniguchi maruyama takada fujimoto takeda sugiyama masuda "
    "sugawara hirano otsuka kojima matsui iwasaki sakurai kinoshita noguchi matsuo nomura kikuchi onishi sugimoto hamada furukawa "
    "ichikawa mizuno komatsu shimada koyama takano yamauchi nishida nishikawa igarashi kitamura yasuda nakata kawaguchi hirata "
    "tsuchiya kawasaki kubota akiyama hattori higuchi iwata taguchi yoshimura nakanishi kawakami ohashi ishihara matsuoka asano "
    "araki okubo ozaki kumagai kuroda nagata kawamura hoshino matsumura naito nishiyama otani hirai oshima iwamoto hayakawa "
    "katayama yokota okazaki arakawa mochizuki kamada narita miyata ishibashi shinohara kawai osawa konishi takayama kurihara "
    "matsubara miyake fukui omori okumura uchiyama kataoka matsunaga kuwahara sekiguchi kitagawa okuda tomita yoshino nakazawa "
    "uehara imamura aoyama shiraishi okawa ohara tajima horiuchi hagiwara miyoshi kodama enomoto kato saito"
).split())
_ROMAJI_GIVEN = re.compile(r"(?i)(?:(?:[kgsztdnhbpmrwyjf]|[kgnhbpmr]y|sh|ch|ts)?[aiueo]{1,2}|n(?![aiueoy])|(?<=[aiueo])[kstp](?=[kstpc])){2,7}$")
_NOT_ROMAJI = frozenset("ken shi ku cho machi eki univ inc note date name site time make use same memo daiichi daini ninja japan tokyo".split())
_LATIN_PAIR = re.compile(r"(?<![A-Za-z0-9_/@.\-])([A-Z][a-z]{2,11}|[A-Z]{3,12})(?=(,? )([A-Z][a-z]{2,11}|[A-Z]{3,12})(?![A-Za-z0-9_/@]))")
_READING = re.compile(r" ?[(/] ?((?:[ァ-ヴー]{2,8}|[ぁ-ん]{2,8})[ ・]?(?:[ァ-ヴー]{2,8}|[ぁ-ん]{2,8})?|[A-Z][A-Za-z]+ [A-Z][A-Za-z]+)(?=[ )/\n]|$)")
# Mr. Smith / Best regards,⏎John Smith
_EN_NAME = r"[A-Z][a-z'\-]+(?: [A-Z]\.)?(?: [A-Z][A-Za-z'\-]+){0,2}"
_EN_FULL = r"[A-Z][a-z]{2,}(?: [A-Z]\.)? [A-Z][a-z]{2,}\b(?!,? ?(?:Inc|Ltd|LLC|Corp|Co)\b)"
_EN_CONTEXT = re.compile(
    r"\b(?:Mr|Ms|Mrs|Dr|Prof)\.? (" + _EN_NAME + r")"
    r"|(?:[Rr]egards|[Ss]incerely|[Cc]heers|[Tt]hanks|[Tt]hank you),?[ \t]*\n{1,3}[ \t]*(" + _EN_NAME + r")(?=[ \t]*(?:\n|$))"
    r"|\b(" + _EN_FULL + r"),? (?:\(|- )?(?:our |the |their )?(?:CEO|CTO|CFO|COO|CMO|CISO|VP of|Head of|Director of|(?:Co-?)?[Ff]ounder|General Counsel)\b"
    r"|\b(?:CEO|CTO|CFO|COO|CMO|CISO|[Ff]ounder),? (" + _EN_FULL + r")")
# email from Daniel Whitfield のような弱い文脈では、よくある名前のときだけ拾う
_EN_GIVEN = frozenset((
    "aaron adam alan albert alex alexander alice amanda amy andrea andrew angela anna anthony arthur ashley barbara benjamin brandon "
    "brian bruce carl carlos carol caroline catherine charles charlotte chris christian christina christine christopher craig cynthia daniel david "
    "deborah dennis diana diego donald douglas edward elena elizabeth emily emma eric eugene evan felix frances francisco frank gabriel gary "
    "george gregory hannah harold helen henry ian isabella jack jacob james janet jason jeffrey jennifer jeremy jessica joan john jonathan "
    "jose joseph joshua juan julia julie justin karen katherine kathryn keith kelly kenneth kevin kimberly kyle larry laura lauren lawrence leo "
    "linda lisa louis lucas luis margaret maria marie marco martin mary matthew megan melissa michael michelle miguel natalie nathan nicholas "
    "nicole oliver olivia oscar pamela patricia patrick paul pedro peter philip rachel ralph raymond rebecca richard robert roger ronald ryan "
    "samantha samuel sandra sara sarah scott sean sebastian sergio sharon simon sophia sophie stephanie stephen steven susan teresa thomas "
    "timothy victoria vincent walter william zachary"
).split())
_EN_FROM = re.compile(r"\b(?:from|with|to|cc|for|meet|contact|ask|tell|(?:contact(?: person)?|name|client) is|I am) (([A-Z][a-z]{2,})(?: [A-Z]\.)? [A-Z][A-Za-z'\-]{2,})\b")
# 清水えり子、加藤 ひなた。「高橋のお客」のような助詞の並びは除く
_KANA_GIVEN = re.compile(
    "(?<![" + KJ + "])([" + KJ + "]{1,3}) ?(?![のはがをにとでもへや][おごた])(?:[ぁ-ん]{2,4}[子美恵代江]?|[ァ-ヴー]{2,5}[子美恵代江]?)\\Z")
_DUMMY_GIVEN = frozenset("太郎 花子 たろう はなこ タロウ ハナコ".split())
_DUMMY_PEOPLE = re.compile(r"(?i)^(?:(?:john|jane|joe) (?:doe|smith)|taro yamada|yamada taro|hanako yamada"
                           r"|(?:test|example|sample|demo|dummy|first ?name|last ?name|your|full|user|admin)\b.*"
                           r"|名無し.*|甲|乙|丙|.*(?:テスト|サンプル|ダミー).*)$")
_MIXED_ORG = re.compile("(?:([" + KT + "]{2,16}|[A-Z][A-Za-z0-9&]{1,16})[" + KJ + "]{1,10}|[" + KJ + "]{2,8}[" + KT + "]{2,16})\\Z")
_GENERIC_KANA = re.compile(
    r"^(?:インター)?ネット$|^(?:デザイン|ペット|スポーツ|ビジネス|オンライン|デジタル|カード|リース|レンタル|リフォーム|クリーニング|テレビ|ラジオ|コンサル|IT|EC|SI"
    r"|AI|NPO|NGO|IR|PR|OEM|BtoB|BtoC|ゲーム|アニメ|アパレル|エステ|ウェブ|Web|セキュリティ|バイク|リサイクル|マンション|ビル)$")
# 「様」の前に来るが、人や会社の名前ではない語
_NOT_SAMA = re.compile(
    r"^.$|[仕同模異斯紋客皆者員位役課達先]$|(?:^|[^本喜波])多$|一$|文字?$"
    r"|(?:本|個|法|友|知|主|新|他|恋|夫|故|病|商|仲介|代理|管理|保証|相続|料理|両|成|老)人$"
    r"|(?:御|貴|会|他|各|弊|両|本|支|同|当|自|数|全|商|神)社$"
    r"|(?:当|貴|各|本|支|販売|代理|加盟|取扱|協力|特約|量販|全|同)店$"
    r"|[施株家店用喪荷船地馬]主$|[先学塾]生$|生徒$|[家遺親]族$|[両肉母父里]親$|[親奥貴先皆]方$"
    r"|(?:旦那|奥|嫁|婿|花嫁|新郎|新婦|子供|息子|子息|令息|令嬢|娘|孫|夫婦|夫妻|兄弟|姉妹|祖父|祖母|父|母|兄|姉|弟|妹)$"
    r"|(?:機関|企業|業者|業界|官公?庁|省庁|当局|行政|店舗|家庭|近所|会社|常連|一行|先輩|後輩|相手|連れ?|運営|事務局|小売|発行体|妊婦|夫人)$"
    r"|(?:専門|作|農|投資|資産|評論|写真|漫画|小説|画|音楽|芸術|実業|起業|建築|政治|愛好|大|宗)家$|[乳幼園男女育]児$|[受講研修実習留学塾]生$"
    r"|[講医教技牧漁匠]師$|(?:看護|薬剤|美容|調理|整備|理容)師$|(?:税理|会計|弁護|弁理|社労|書|栄養|介護福祉|保育)士$|[元下]請け?$|[貸借売買雇依頼発注契約]主$"
    r"|[元]$|^[々皆隣卸上左右両有何逆貴王皇殿]+$|^王[子女]$"
    r"|(?:代表|担当|責任|窓口|受付|業者|施設|団体|自治体|役場|警察|消防|管理組合|理事会|監督|監査|一同)$"
    r"|(?:営業|総務|経理|人事|法務|開発|技術|企画|購買|製造|広報|情報|業務|管理|各|支援)部(?:門|署)?$|部署$"
    r"|^(?:事務|営業|保育|役|裁判|市役|区役)所$|[陛殿閣]下$|[社会部課係店所院校園館団室局次議市区町村学隊事合]長$"
    r"|^(?:苦労|世話|馳走|得意|先祖|生憎|天皇|大名|地蔵|観音|仏|神|王|姫|若|上)$")
_NOT_SAMA_KANA = re.compile(
    r"(?:ユーザー?|オーナー|パートナー|クライアント|メーカー|ベンダー?|スタッフ|メンバー|ゲスト|スポンサー|テナント|リーダー"
    r"|マネー?ジャー|エンジニア|デザイナー|カスタマー|サプライヤー?|ホスト|ドライバー"
    r"|モニター?|ライター|フォロワー|リスナー|プレー?イ?ヤー|ドナー|ファン|コーチ|リピーター|インフルエンサー|ホルダー|バリデーター?"
    r"|アンバサダー|モデレーター|コーディネーター|ナビゲーター|ボランティア|フリーランス|デベロッパー|ファウンダー|インベスター|コントリビューター"
    r"|トレーナー|アーティスト|クリエー?イ?ター|コンサルタント|アドバイザー|ディレクター|プロデューサー|オペレーター?|サポーター"
    r"|バイヤー|セラー|ディーラー|ドクター|ビジター|インストラクター|エージェント|プロバイダー?)$"
    # 「カクウシステム様」「アオゾラホテル様」は社名なので、単独のときだけ除く
    r"|^(?:システム|グループ|チーム|メディア|ブランド|オフィス|ホテル|レストラン|サロン|クリニック|スクール|カフェ|ストア|ショップ|サイト|キャリア"
    r"|マンション|ビル|アパート|ペット|ファミリー|コミュニティ|スタートアップ|ベンチャー|コントラクト|アカウント|ウォレット|アドレス|サーバー?|プログラム"
    r"|ビジネス|セミナー|イベント|プロジェクト|サービス|アプリ|センター|テナント|フランチャイズ|チェーン)$")
_NOT_SAMA_LATIN = re.compile(
    r"(?i)^(?:vip|api|url|id|os|pc|it|sier|ses|pm|pl|po|c[a-z]o|hr|pr|qa|ui|ux|npo|ngo|oem|ec|sns|web|app|user|owner"
    r"|client|customer|guest|admin|vendor|partner|unix|linux|posix|abc|xyz|aaa|bbb|foo|bar|hoge|fuga|piyo|test|sample"
    r"|example|dummy|name|x+|y+|z+|gnu|c|html|xml|json|sql|lisp|perl|java)$")
_ORG_WORD = (
    r"(?:商事|物産|商会|商店|建設|工業|興業|産業|製作所|製薬|製菓|電機|電気|電器|電工|電力|鉄道|銀行|金庫|証券|保険|生命|損保"
    r"|不動産|地所|運輸|運送|物流|倉庫|食品|水産|農園|酒造|化学|石油|ガス|通信|放送|新聞|出版|印刷|書店|大学|学園|学院|高校"
    r"|病院|医院|歯科|薬局|旅館|組合|協会|連盟|財団|社団|法人|機構|事務所|研究所|事業団|公社|精機|機械|金属|重工|自動車"
    r"|航空|観光|交通|設計|設備|技研|紡績)")
_ORG_END = re.compile("(?:" + _ORG_WORD + "|[省庁県府市社店園院館組堂屋])$")
# 組織の種類だけを指す語（病院様、保険会社様、税務署様）
_ORG_TYPE = re.compile(
    "^(?:" + _ORG_WORD + "|信用|学校|専門|工場|問屋|工務|事業|小売|飲食|テレビ|局|歯科|介護|総合|大学|地方|都市|国公?立|公立|私立|県立|市立|市|区|県|府|税務|警察|消防|保健|設計|会計|法律|特許|美容|理容|保育"
    "|幼稚|図書|美術|博物|体育|商工|会議|学習|語学|実行|委員|自治|町内|同窓|後援|取引|投資|広告|制作|開発|受託|運営|管理|関連|金融|国税|監査|施設|当"
    "|室|署|役所|庁|館|所|園|塾|会|場|部|課|院|堂|寺|社|店|法人)+$")
_ORG_CLEAR = re.compile("(?:..(?:" + _ORG_WORD + ")|(?<![会弊当自他同御貴各両数])社)$")
# 名前の直前にあっても社名ではない語（「本日の高橋様」「担当の高橋様」）
_NOT_ORG = re.compile(
    r"(?:[本昨明今当翌前先][日朝晩週月年回]|先日|今後|午前|午後|担当|窓口|責任者|顧客|取引先|得意先|御社|貴社|弊社|当社|自社|他社|同社|先方"
    r"|当方|上記|下記|以下|以上|前述|社内|社外|新規|既存|代表|営業|総務|経理|人事|法務|開発|技術|情報|広報|管理|全員|以外|関係者"
    r"|お客|客先|平素|拝啓|前略|件名|宛先|宛名|氏名|名前|至急|重要|緊急|参加者|出席者|欠席者|講師|司会|議長|曜日?|[0-9月日時分]"
    r"|[部課係室局]|支[店社]|本[店社]|チーム|グループ|センター|ユーザー?|メール|マネー?ジャー|リーダー"
    r"|マーケ(?:ティング)?|(?:フロント|バック)(?:エンド|オフィス)?|インフラ|デザイン|サポート|サクセス|プロダクト|エンジニア(?:リング)?|セールス|コーポレート"
    r"|オペレーション|ロジスティクス|ヘルプデスク|セキュリティ|コンサル(?:ティング)?|プロジェクト|アプリ|ウェブ|情シス"
    r"|(?i:pmo?|qa|sre|devops|ios|android|web|frontend|backend|design|marketing|sales|support|engineering)|" + TITLES + r")$")


def _line_at(text, at):
    """at を含む行（長い行は前後 200 文字まで）"""
    start = max(text.rfind("\n", 0, at) + 1, at - 200)
    end = text.find("\n", at, at + 200)
    return text[start:end if end >= 0 else at + 200]


def sample_person(name):
    """山田 太郎、John Doe のような見本の氏名か（進太郎のような実在する名前は残す）"""
    if _DUMMY_PEOPLE.match(name):
        return True
    joined = re.sub("[ ・]", "", name.translate(VARIANTS))
    return joined in NOT_NAMES or any(
        joined.endswith(g) and (joined[:-len(g)] in SURNAMES or joined[:-len(g)] in SURNAMES_ONE or joined == g)
        for g in _DUMMY_GIVEN)


def _given_ok(g):
    """名前（姓名の「名」）によく使われる字の並びか"""
    if g in NOT_GIVEN:
        return False
    if len(g) == 1:
        return g in GIVEN_ONE
    if len(g) == 2:
        return g[0] in GIVEN_HEAD and g[1] in GIVEN_TAIL
    return len(g) == 3 and g[0] in GIVEN_HEAD and g[2] in GIVEN_TAIL3


def _name_length(run):
    """漢字の並びが「苗字 + 名前」で始まるときの長さ。違えば 0"""
    for n in (3, 2):
        if run[:n] in SURNAMES:
            for k in (3, 2, 1):
                given, rest = run[n:n + k], run[n + k:]
                if len(given) == k and _NAME_TAIL.match(rest):
                    if given in _DUMMY_GIVEN or run[:n + k] in NOT_NAMES or run in NOT_NAMES:
                        return 0
                    if _given_ok(given):
                        return n + k
    return 0


def _surname_before(s):
    """文字列の末尾が苗字ならその長さ（「…の田中」→ 2）"""
    s = s.translate(VARIANTS)
    for n in (3, 2):
        if len(s) >= n and s[-n:] in SURNAMES:
            return n
    if s[-1:] in SURNAMES_ONE and not re.match("[" + KJ + "]", s[-2:-1]):
        return 1
    return 0


def _org_before(text, end):
    """「架空商事の高橋様」「架空商事 営業部 高橋様」の、社名にあたる部分"""
    m = re.search(
        "(?:([" + NM + "]{3,24}|[A-Z][A-Za-z0-9&.\\-]{2,24}))"
        "(?: ?の ?| )(?:[" + NM + "]{1,10}(?:部|課|室|係|局|グループ|チーム|支店|支社|営業所|事業所|オフィス|本部|担当)(?: ?の ?| ?)){0,2}"
        "(?:" + TITLES + r" ?)?\Z", text[max(0, end - 60):end])
    if not m or _NOT_ORG.search(m.group(1)) or _is_field_word(m.group(1)):
        return None
    start = max(0, end - 60) + m.start(1)
    return start, start + len(m.group(1))


def detect_person(text):
    found, plain = [], text.translate(VARIANTS)

    # 1. 漢字のフルネーム。文脈がなくても「苗字 + 名前らしい字」の並びなら拾う。
    for m in _HAN_RUN.finditer(plain):
        run, i = m.group(0), 0
        while i <= len(run) - 3:
            if (i == 0 or run[i - 1] in BEFORE_NAME or run[max(0, i - 2):i] in LEAD_WORDS) and (run[i:i + 2] in SURNAMES or run[i:i + 3] in SURNAMES):
                n = _name_length(run[i:])
                if n:
                    found.append((m.start() + i, m.start() + i + n, "person"))
                    i += n
                    continue
            i += 1
    for m in _SPACED_NAME.finditer(plain):
        surname, given = m.groups()
        if surname not in SURNAMES and surname not in SURNAMES_ONE:
            continue
        for k in (3, 2, 1):
            if len(given) >= k and _given_ok(given[:k]) and _NAME_TAIL.match(given[k:]):
                if given[:k] not in _DUMMY_GIVEN and surname + given[:k] not in NOT_NAMES:
                    found.append((m.start(), m.start(2) + k, "person"))
                break

    # 2. 苗字 + 役職（田中社長、佐藤部長）
    for m in _TITLE.finditer(plain):
        end = m.start() - (plain[m.start() - 1:m.start()] == " ")
        n = _surname_before(plain[max(0, end - 4):end])
        if n:
            found.append((end - n, end, "person"))
            org = _org_before(text, end - n)
            if org:
                found.append((org[0], org[1], "company"))

    for m in re.finditer("(?:" + TITLES + "|担当者?|窓口|代表)の([" + KJ + "]{2,3})(?=から|より|まで|です|[がはにとをもへ、。,.\n]|$)", plain):
        if m.group(1) in SURNAMES:
            found.append((m.start(1), m.end(1), "person"))

    # 3. 敬称（様・さま・殿・氏）。「さん」は社内の呼び方と区別できないので、1. のフルネームだけに任せる。
    for m in _SAMA.finditer(plain):
        window = plain[max(0, m.start() - 60):m.start()]
        kana = _KANA_GIVEN.search(window)
        if kana and (kana.group(1) in SURNAMES or kana.group(1) in SURNAMES_ONE) and not sample_person(kana.group(0)):
            found.append((m.start() - len(kana.group(0)), m.start(), "person"))
            continue
        token = _LAST_TOKEN.search(window)
        if not token:
            continue
        word, start = token.group(0), max(0, m.start() - 60) + token.start()
        while word[:2] in LEAD_WORDS and len(word) > 2:
            word, start = word[2:], start + 2
        polite = "様" in m.group(0) or "さま" in m.group(0)
        rule = _honorific_rule(word, token, polite)
        mixed = _MIXED_ORG.search(window) if polite and not token.group(3) else None
        if mixed and (rule == "company" or (_ORG_END.search(word) and not (
                _NOT_SAMA.search(word) or _NOT_SAMA_KANA.search(mixed.group(1) or "") or _GENERIC_KANA.match(mixed.group(1) or "")))):
            # 「ヒバリ証券様」「架空ペイ様」のように、カタカナや英字と漢字が混ざった社名
            rule, start = "company", max(0, m.start() - 60) + mixed.start()
            while plain[start:start + 2] in LEAD_WORDS and m.start() - start > 3:
                start += 2
        if not rule:
            continue
        if rule == "person":
            surname = re.search("(?<![" + KJ + "])([" + KJ + "]{1,3}) $", plain[max(0, start - 5):start])
            if surname and (surname.group(1) in SURNAMES or surname.group(1) in SURNAMES_ONE):
                start -= len(surname.group(0))
        found.append((start, m.start(), rule))
        org = _org_before(text, start)
        if org:
            found.append((org[0], org[1], "company"))

    for m in re.finditer(r" ?さん", plain):  # 「架空商事の高橋さん」のように、社名と並ぶとき
        kana = _KANA_GIVEN.search(plain[max(0, m.start() - 10):m.start()])
        if kana and kana.group(1) in SURNAMES and not re.search("[のはがをにとでもへや]", kana.group(0)):
            found.append((m.start() - len(kana.group(0)), m.start(), "person"))
            continue
        n = _surname_before(plain[max(0, m.start() - 4):m.start()])
        org = _org_before(text, m.start() - n) if n else None
        if org and _ORG_CLEAR.search(text[org[0]:org[1]]):
            found += [(m.start() - n, m.start(), "person"), (org[0], org[1], "company")]

    # 「架空商事の高橋です」「架空商事 高橋と申します」。メールの書き出し。
    for m in re.finditer(r"(?:です(?=[。、\n]|$)|と申します|でございます|より(?=[。、\n]|$))", plain):
        n = _surname_before(plain[max(0, m.start() - 4):m.start()])
        org = _org_before(text, m.start() - n) if n else None
        if org:
            found += [(m.start() - n, m.start(), "person"), (org[0], org[1], "company")]

    # 4. メールの差出人やコミットの作者（Keisuke Takahashi <...>）
    for m in _MAIL_NAME.finditer(text):
        if not sample_person(m.group(1)):
            found.append((m.start(1), m.end(1), "person"))

    # 5. ローマ字の氏名、Mr. / Ms.、英文メールの結び
    for m in _LATIN_PAIR.finditer(text):
        if _LEGAL_LINE.search(_line_at(text, m.start())):
            continue
        first, second = m.group(1).lower(), m.group(3).lower()
        for surname, given in ((second, first), (first, second)):
            if surname in ROMAJI_SURNAMES and given not in _NOT_ROMAJI and _ROMAJI_GIVEN.match(given):
                found.append((m.start(), m.end(3), "person"))
                break
    for m in _EN_CONTEXT.finditer(text):
        g, name = m.lastindex, m.group(m.lastindex)
        if g > 2 and (_NOT_EN_NAME.search(name) or _PUBLIC_VENDOR.match(name.split()[0])):
            continue
        if not (sample_person(name) or _LEGAL_LINE.search(_line_at(text, m.start(g)))):
            found.append((m.start(g), m.end(g), "person"))

    for m in _EN_FROM.finditer(text):
        if m.group(2).lower() in _EN_GIVEN and not (
                sample_person(m.group(1)) or _NOT_EN_NAME.search(m.group(1)) or _LEGAL_LINE.search(_line_at(text, m.start(1)))):
            found.append((m.start(1), m.end(1), "person"))

    # 氏名の直後の読み仮名やローマ字: 中村 美咲（ナカムラ ミサキ）
    for start, end, _ in list(found):
        m = _READING.match(text, end)
        if m:
            found.append((m.start(1), m.end(1), "person"))
    return found


def _honorific_rule(word, token, polite):
    """敬称の前の語を person / company / None に振り分ける"""
    if token.group(3):                                   # 英字
        if not polite or _NOT_SAMA_LATIN.match(word):
            return None
        return "person" if re.match(r"[A-Z][a-z]+ [A-Z][a-z]+$", word) else "company"
    if token.group(2):                                   # カタカナ
        if not polite or _NOT_SAMA_KANA.search(word) or placeholder_name(word):
            return None
        return "person" if "・" in word else "company"
    if word[:3] in SURNAMES or word[:2] in SURNAMES:
        if word[2:] in _DUMMY_GIVEN or word[3:] in _DUMMY_GIVEN:
            return None
        return "company" if _ORG_END.search(word[2:]) else "person"
    if len(word) == 1:
        return "person" if word in SURNAMES_ONE and word != "王" else None
    if not polite:
        return "person" if _surname_before(word) else None  # 「氏」「殿」は苗字が分かるときだけ
    if _NOT_SAMA.search(word) or _is_field_word(word):
        return "person" if _surname_before(re.sub(TITLES + "$", "", word)) else None
    if _ORG_TYPE.match(word):
        return None
    return "company" if _ORG_END.search(word) or len(word) > 5 else "person"


# --- 会社名

_CORP = (r"(?:(?:株式|有限|合同|合資|合名|相互)会社|\([株有同財社医独学福]\)|[㈱㈲]|(?:一般|公益)(?:社団|財団)法人"
         r"|(?:特定非営利活動|NPO|学校|医療|社会福祉|宗教|監査|税理士|弁護士|司法書士|社会保険労務士|特許業務|独立行政"
         r"|国立大学|国立研究開発)法人(?:社団|財団)?|(?:事業|農業|漁業|生活|企業)?協同組合)")
_CORP_EN = (r"(?:Inc\.?|Incorporated|Corp\.?|Corporation|Co\.,? ?Ltd\.?|Ltd\.?|LLC|L\.L\.C\.|LLP|GmbH|PLC"
            r"|Pte\.? ?Ltd\.?|Pty\.? ?Ltd\.?|K\.K\.|Limited)")
CORP_RE = re.compile(_CORP)
# 「株式会社の」「株式会社として」など。ひらがなの社名（はてな、とらや型）と助詞を分ける。
_PARTICLE = (r"(?:の|が|を|へ|で|も|と(?:し|い|す|の|は|も|か|な|$)|に(?:お|よ|つ|す|な|は|も|て|限|$)|は(?:あ|ど|い|そ|こ|し|す|き|ま|じ|$)"
             r"|や(?:そ|り|は|$)|か(?:ら|ど|つ|も|は|が|を|し|$)|な(?:ど|ら|の|ん|く|し|い|り|っ|$)|だ(?:け|と|っ|か|が|$)|しか|さん|さま"
             r"|って|より|まで|また|もし|およ|ある|いう|する|です|ます|あて)")
_CO_AFTER = re.compile(
    r"( ?)([A-Za-z0-9][A-Za-z0-9&'.\-]*(?: [A-Z0-9][A-Za-z0-9&'.\-]*){0,3}(?![" + NM + r"])"
    r"|[" + NM + r"]{2,30}|(?!" + _PARTICLE + r")[ぁ-ん]{2,10}[" + NM + r"]{0,12})")
_CO_BEFORE = re.compile(
    r"((?:[A-Z][A-Za-z0-9&'.\-]* ){0,3}[A-Za-z0-9][A-Za-z0-9&'.\-]*|[" + NM + r"]{2,30}|[ぁ-ん]{3,8})( ?)\Z")
# 社名の後ろに続く語。ここから先は社名ではない。
_CO_CUT = re.compile(
    r"様|殿|御中|向|宛|代表|取締役|担当|案件|本社|支社|支店|所属|在籍|勤務|出身|及び|並びに|又は|各位|(?:営業|総務|経理|人事|法務"
    r"|開発|技術|企画|購買|製造|広報|情報システム|管理|事業|マーケティング|システム|デジタル|経営企画)(?:本部|部|課|室|グループ)")
_CO_GENERIC = re.compile(
    r"^(?:(?:非)?(?:上場|公開)|大手|中小|各|当|親|子|孫|特例|外国|日本の|一般|種類|新設|存続|消滅|設立|登記|定款|制度|形態|以外|会社|法人"
    r"|弊社|当社|自社|他社|御社|貴社|同社|親会社|子会社|関連会社|取引先|販売元|発売元|製造元|発行元|運営会社|運営元|提供元|株主|役員|社員|従業員"
    r"|第?[0-9]+(?:年|期|回|条|章|号|月).*|組織変更|組織|化|法|等|名|間|側|内|外|数|例|略|なし|あり|一覧|情報|概要|検索|番号|所在地|住所|コード|表記|省略|[前後]株(?:[・,、/ ]*(?:[前後]株)?)*|有無|合併|分割"
    r"|株式|有限|合同|御中|の.*|[0-9年月日.\-]+)$|^(?:設立|登記|定款|組織変更)")
_PLACEHOLDER = re.compile(
    r"(?i)^(?:[〇○◯●△□×x*_?・\-]+|[a-z]{1,2}社?|a+|b+|c+|x+|y+|z+|abc|xyz|foo(?:bar)?|bar|baz|hoge\w*|fuga|piyo|acme|(?:example|sample|test|demo|dummy)(?: .*)?"
    r"|contoso|fabrikam|wayne enterprises|stark industries|northwind|globex|initech|umbrella|hooli|your .*|my .*|甲|乙|丙|丁)$"
    r"|サンプル|テスト|ダミー|デモ|ほげ|ふが|見本|例示|なになに|なんとか|まるまる|どこどこ|[〇○◯△×]{2}")
_ONCHU = re.compile("([" + NM + "]{2,30}(?: [" + NM + "]{2,20}){0,2}) {0,3}御中")
_DEPT_ONLY = re.compile(
    r"^(?:ご?担当(?:者|部署)?|各位|関係者(?:各位)?|(?:総務|経理|人事|法務|営業|開発|企画|技術|購買|資材|広報|情報システム|システム|管理|業務|採用"
    r"|カスタマー(?:サポート)?|サポート|製造|品質|研究|財務|会計|監査|マーケティング)?(?:本部|部門|部|課|係|室|局|担当|センター|窓口|事務局|チーム)"
    r"|御?会社|貴社|御社|会社名|企業名|顧客名|宛名|宛先|様)$")
_CO_EN = re.compile(
    r"(?<![A-Za-z0-9&'.\-])((?:[A-Z][A-Za-z0-9&'\-]*,? ){1,4})" + _CORP_EN + r"(?![A-Za-z0-9])")
# ライセンス表記や著作権表示の会社名は、コードと一緒に貼られる公開情報
_LEGAL_LINE = re.compile(r"(?i)copyright|\(c\)|©|licen[sc]|all rights reserved|trademark|warrant|author|spdx|patent|provided by|disclaim")
_PUBLIC_VENDOR = re.compile(
    r"(?i)^(?:google|microsoft|apple|amazon(?:\.com| web services| technologies)?|meta(?: platforms)?|facebook|oracle|ibm"
    r"|international business machines|red hat|canonical|intel|nvidia|amd|advanced micro devices|arm|adobe|mozilla|github|gitlab|twitter"
    r"|netflix|cloudflare|digital ?ocean|hashicorp|docker|elastic\w*|mongodb|vmware|sun microsystems|hewlett.packard.*|sap|salesforce|stripe"
    r"|openai|anthropic|slack.*|atlassian|jetbrains|vercel|.*foundation|the .*"
    r"|npm|nginx|cisco.*|samsung.*|qualcomm.*|texas instruments|unicode|w3c|zeit|automattic|dropbox|yahoo.*|line|aws|azure|gcp|notion|figma"
    r"|zoom|datadog|sentry|twilio|shopify|paypal|visa|mastercard|tesla|dell|hp|lenovo|sony|x|グーグル|マイクロソフト|アップル|アマゾン|メタ"
    r"|オラクル|セールスフォース|インテル|エヌビディア|アドビ|シスコ(?:システムズ)?|ヤフー|ソニー|トヨタ|任天堂)$")


# 「KAKUU社との定例」「アルファ社向けの提案書」。製品や公開企業の話題（Google社のAPI）と
# 区別するため、取引の文脈があるときだけ拾う。
_DEAL = (r"(?:案件|定例|商談|打ち?合わ?せ|会議|MTG|ミーティング|キックオフ|契約|見積|請求|発注|受注|納品|検収|提案|要望|依頼"
         r"|問い?合わ?せ|議事録|報告書|NDA|PoC|監査|プロジェクト|担当|メール|資料|先方|役員|社長|代表)")
_SHA_RE = re.compile(
    "(?<![" + NM + r".\-])([A-Z][A-Za-z0-9&.\-]{1,30}(?: [A-Z][A-Za-z0-9&.\-]{1,30}){0,2} ?|[" + NM + "]{2,16})社"
    r"(?=様|さま|さん|御中| ?向け| ?宛|(?:と|から|へ|より|に|側|内)?(?:の|は|も)?(?:次回|前回|今[日週月]|来[週月]|先[日週月]|昨日|明日|本日)?の?"
    + _DEAL + "|の[" + NM + r"A-Za-z0-9 ]{1,20}の?(?:監査|見積|提案|議事録|定例|商談|案件|請求|納品|検収|NDA|PoC|キックオフ))")
_NOT_SHA = re.compile(
    r"(?:^|.)(?:[会弊当自他同御貴各両数全本支親子商神出入退0-9一二三四五六七八九十百千])$|^(?:新聞|出版|通信|旅行|印刷|放送|広告|競合|協力|関連|提携|取引|委託|受託"
    r"|発注|受注|開発|制作|運営|元請け?|下請け?|グループ|パートナー|ベンダー|クライアント|コンサル|大手|複数|別|該当|対象|顧客|前|現|元|次)$")


# 法人格がなくても社名と分かる語尾。一般語の辞書と技術文書で、社名以外に当たらないことを確かめたものだけ。
# 銀行・証券・工業・印刷などは「地方銀行」「割引証券」のように一般語になるので入れない。
_ORG_BARE_RE = re.compile(
    "(?<![" + NM + "])([" + NM + "]{2,16}?(?:ホールディングス|フィナンシャル(?:グループ)?|コーポレーション|インダストリーズ?|システムズ|テクノロジーズ"
    "|ソリューションズ|パートナーズ|商事|物産|商会|製作所|信用金庫|興業|工務店|製薬|電機|酒造|鉄工所|(?:設計|法律|会計|税理士|特許)事務所))"
    "(?![" + KT + "展法]|会社|業界?|大手|各社|権|収入|組合)")
# 「クライアントはヒバリ証券です」
_CLIENT_IS = re.compile(
    "(?:クライアント|顧客|取引先|発注元|委託元|受注先|請求先|納品先|契約先|提案先|訪問先|商談先|相手先?|先方)(?:企業|名)?は([" + NM + "]{2,20}" + _ORG_WORD + ")(?=です|で[、す]|[。、\n]|$)")
_NOT_BARE = re.compile("^(?:顧問|提携|担当|総合|大手|中堅|中小|外資系?|日系|国内|海外|各種?|他|主要|民間|地元|地方|専門|有名|某|個人|一般|同業|競合|老舗|近所の?|町の?|持株"
                       "|三菱|三井|住友|伊藤忠|日立|村田|島津|大塚|小林|ロート|塩野義|久光)")


_ACCOUNT_HOLDER = re.compile(
    r"(?<![ァ-ヴー])[カユド]\) ?[ァ-ヴー][ァ-ヴー ]{1,30}[ァ-ヴー]|[ァ-ヴー][ァ-ヴー ]{1,30}[ァ-ヴー] ?\([カユド]\)?(?![ァ-ヴー])")
_BANK_CONTEXT = re.compile(r"普通|当座|口座|振込|名義|銀行|信金|支店")


def placeholder_name(core):
    """株式会社ABC、〇〇商事、サンプル株式会社のような見本の名前"""
    return _PLACEHOLDER.search(core) is not None


def strip_corp(name):
    """社名から法人格を外した芯（株式会社架空商事 → 架空商事）"""
    name = name.strip()
    while True:
        core = re.sub(r"^" + _CORP + r"\s*|\s*" + _CORP + r"$", "", name)
        core = re.sub(r"(?:,? +|,)" + _CORP_EN + r"$", "", core).strip(" ,・")
        if core == name:
            return core
        name = core


def _company_core(raw, tail=False):
    """法人格に隣り合う文字列のうち、社名にあたる部分。社名でなければ空文字"""
    if not tail:
        cut = _CO_CUT.search(raw, 2)
        raw = raw[:cut.start()] if cut else raw
        raw = re.sub("(?<=[ぁ-ん" + KJ + KT + "])(?:さん|さま|として|から|まで|より|[のがはをにとでもへや])$", "", raw)
    core = CORP_RE.sub("", raw).strip(" .-・&'")
    if len(core) < 2 or _CO_GENERIC.search(core) or placeholder_name(core):
        return ""
    if tail and re.search(r"^[ぁ-ん]+[るたのいうはがをにとでもやへび]$", core):
        return ""  # 「…という株式会社」「…した株式会社」
    return raw.rstrip(" .-・&'")


def detect_company(text):
    found, used = [], 0
    for m in CORP_RE.finditer(text):
        s, e = m.span()
        if s < used:
            continue
        a = _CO_AFTER.match(text, e)
        b = _CO_BEFORE.search(text[max(used, s - 40):s])
        after = _company_core(a.group(2)) if a else ""
        before = _company_core(b.group(1), True) if b else ""
        if m.group(0) == "(同)":  # 「PID (同)」は「同上」の意味。くっついているときだけ合同会社
            after, before = (after if a and not a.group(1) else ""), (before if b and not b.group(2) else "")
        if after and before and a.group(1) != b.group(2):
            # 片側だけ空白で離れていれば、くっついている側を社名とみなす
            if a.group(1):
                after = ""
            else:
                before = ""
        if after or before:
            start = s - len(b.group(0)) if before else s
            while before and text[start:start + 2] in LEAD_WORDS and s - start > 3:
                start += 2
            end = a.start(2) + len(after) if after else e
            found.append((start, end, "company"))
            used = end
    for m in _ACCOUNT_HOLDER.finditer(text):
        if _BANK_CONTEXT.search(text[max(0, m.start() - 60):m.start()]):
            found.append((m.start(), m.end(), "company"))
    for m in _ONCHU.finditer(text):
        parts = m.group(1).split(" ")
        if not all(_DEPT_ONLY.match(p) or placeholder_name(p) or not strip_corp(p) for p in parts):
            found.append((m.start(1), m.end(1), "company"))
    for m in _CLIENT_IS.finditer(text):
        if not (_ORG_TYPE.match(m.group(1)) or _NOT_BARE.match(m.group(1)) or _GENERIC_KANA.match(re.sub(_ORG_WORD + "$", "", m.group(1)))):
            found.append((m.start(1), m.end(1), "company"))
    for m in _ORG_BARE_RE.finditer(text):
        name, start = m.group(1), m.start(1)
        while name[:2] in LEAD_WORDS and len(name) > 3:
            name, start = name[2:], start + 2
        if not (_NOT_BARE.match(name) or placeholder_name(name)):
            found.append((start, m.end(1), "company"))
    for m in _SHA_RE.finditer(text):
        name = m.group(1).strip()
        if not (_NOT_SHA.search(name) or _PUBLIC_VENDOR.match(name) or placeholder_name(name) or _is_field_word(name)):
            found.append((m.start(1), m.end(1) + 1, "company"))
    for m in _CO_EN.finditer(text):
        name = m.group(1).strip(" ,")
        if not (_LEGAL_LINE.search(_line_at(text, m.start())) or _PUBLIC_VENDOR.match(name) or placeholder_name(name)):
            found.append((m.start(1), m.end(), "company"))
    return found


# --------------------------------------------- detectors: labels and tables

# 項目名や入力例として現れる語。名前や社名の「値」としては扱わない。
FIELD_WORDS = frozenset((
    "氏名 名前 お名前 姓 名 姓名 フリガナ ふりがな カナ 会社 会社名 企業 企業名 法人名 社名 店舗名 顧客 顧客名 顧客id 取引先 取引先名 "
    "クライアント クライアント名 担当 担当者 担当者名 担当営業 営業担当 代表者 代表者名 部署 部署名 所属 役職 職種 業種 電話 電話番号 携帯 "
    "携帯電話 tel fax メール メールアドレス email e-mail mail 住所 郵便番号 所在地 都道府県 生年月日 誕生日 年齢 性別 国籍 売上 売上高 "
    "金額 単価 数量 件数 個数 合計 小計 税率 請求金額 契約金額 ステータス 状態 進捗 種別 区分 分類 カテゴリ 備考 メモ コメント 日付 日時 期限 "
    "契約日 登録日 更新日 作成日 開始日 終了日 コード 番号 id no 項目 項目名 型 説明 内容 例 順位 国 地域 url ホームページ パスワード "
    "company client customer contact phone address title role department status type description note notes value key date "
    "string text varchar char int integer number boolean bool datetime timestamp uuid json enum null none true false object "
    "array required optional yes no unknown other total test sample example dummy 必須 任意 入力 選択 未定 未設定 未入力 未登録 "
    "不明 なし 無し 無 有 あり 有り 同上 本人 全員 各自 各社 個人 法人 匿名 非公開 公開 省略 空欄 文字列 数値 整数 真偽値 自動 手動 新規 既存 "
    "社内 社外 上様 自分 私 弊社 当社 御社 貴社 自社 他社 同社 先方 双方 両社 別紙 別途 下記 上記 以下 後日 確認中 情シス 国内 海外 在宅 本社 支社 本店 支店 本部 "
    "管理者 利用者 開発者 責任者 運営者 送信者 受信者 代理人 保護者 親権者 配偶者 家族 上長 上司 部下 社員 会社員 自営業 主婦 学生 無職 代表取締役 各位 変数 仮 漢字 "
    "カタカナ ひらがな 半角カナ 全角カナ 半角カタカナ 全角カタカナ ローマ字 匿名希望 不要 屋号 屋号可 未割当 倉庫 工場 "
    "本文 件名 題名 見出し 画面 一覧 詳細 検索 確認 変更 追加 削除 編集 保存 送信 戻る 次へ 登録 更新 印刷 設定 "
).split())
_NOT_VALUE = re.compile(
    r"^[\W_\d]*$|[=;{}<>\[\]$%\\*]"
    r"|(?:です|ます|ました|ません|する|した|して|しない|される|された|ください|下さい|こと|もの|場合|とき|など|文字|以内|以上|以下|まで"
    r"|必須|任意|可能|不可|入力|選択|表示|変更|追加|削除|設定|登録|確認|検索|一覧|情報|番号|種別|区分|コード|名前|名称|項目|未定|検討中|調整中)$"
    r"|^(?:必須|任意|入力|選択|未|要|最大|最小|半角|全角|なし|全て|すべて|この|その|どの|各)"
    r"|を|[" + KJ + KT + "][はがに][" + KJ + KT + "]")

_LABEL_PERSON2 = (r"(?:[" + KJ + r"]{0,4}氏名|お名前|(?:契約|申込|申請|受取|依頼|発注|紹介|相続|保証|入居|署名|記入|被保険)[者人]名?"
                  r"|(?:会員|患者|社員|従業員|生徒)名|(?:口座)?名義人?|宛名|(?:氏名)?(?:フリガナ|ふりがな)|full[ _]?name)")
_LABEL_PERSON1 = (r"(?:(?:ご|先方|御社|貴社|お客様|顧客)?の?(?:ご)?担当者?(?:名|様)?|代表者名?|代表取締役(?:社長)?"
                  r"|contact[ _](?:name|person)|attn)")
_LABEL_COMPANY = (r"(?:[" + KJ + r"]{0,4}(?:会社名|企業名|法人名)|[御貴]?社名|顧客名|(?:取引|得意|仕入|請求|納品|契約|勤務)先名?|発注元|受注先"
                  r"|所属会社|クライアント名|(?:company|client|customer)[ _]name)")
_LABEL = re.compile(
    r"(?i)(?:(?P<p2>" + _LABEL_PERSON2 + r")|(?P<p1>" + _LABEL_PERSON1 + r")|(?P<co>" + _LABEL_COMPANY + r")"
    r"|(?<![" + KJ + KT + r"\w])名前)"
    r"(?: ?\([^)\n]{1,12}\))?[\"'`*_\])】」]{0,3}[ \t]*[:=][ \t]*[\"'`「*]{0,3}"
    r"(?P<v>[^\s\"'`」,、。|<>(/:=][^\n\"'`」,、。|<>(\t/:=]{1,40})(?P<more>[:=])?")
_QUOTED_PAIR = re.compile(r"(?<![\w$])[\"']?([\w$]{2,32})[\"']?\s{0,3}[:=]\s{0,3}([\"'`])([^\"'`\n]{2,40})\2")
_KEY_COMPANY = re.compile(r"(?i)compan|client|customer|corp|vendor|partner|organi[sz]ation|会社|企業|顧客|取引先|クライアント")
_KEY_PERSON = re.compile(r"(?i)(?:name|sei|mei|kana|kanji|person|contact|author|owner|user)$|氏名|名前|担当|姓名")

_ROLES = (
    ("person2", re.compile(r"^(?:" + _LABEL_PERSON2 + r"|姓名|名義)$", re.I)),
    ("person1", re.compile(r"^(?:" + _LABEL_PERSON1 + r"|担当者氏名|pic(?: name)?|contact|customer|(?:sales )?rep)$", re.I)),
    ("company", re.compile(r"^(?:" + _LABEL_COMPANY + r"|会社|企業|顧客|クライアント|取引先|所属|company|client|account name)$", re.I)),
    ("birthdate", re.compile(r"^(?:生年月日|誕生日|birth ?da(?:te|y)|date of birth|dob)$", re.I)),
    ("password", re.compile(r"^(?:(?:初期|仮)?パスワード|password|pass|pwd?|api ?キー|api ?key|secret|token|暗証番号)$", re.I)),
    ("name", re.compile(r"^(?:name|名前|姓|名|last ?name|first ?name|sei|mei)$", re.I)),
)
# 「名前」「name」列は、これらの列と一緒にあるときだけ人名とみなす
_PERSONAL_COLUMN = re.compile(r"(?i)^(?:tel|phone.*|電話.*|携帯.*|e?-?mail.*|メール.*|住所|address|年齢|age|性別|部署.*|役職|生年月日"
                              r"|会社.*|所属|company|birth.*|姓|名|department|title)$")


_NOT_EN_NAME = re.compile(
    r"(?i)\b(?:team|managers?|engineers?|engineering|dep(?:artmen)?t|support|payable|receivable|sales|office|admin\w*|group|designers?|developers?"
    r"|director|lead(?:er)?|owner|users?|services?|desk|center|backend|frontend|product|project|marketing|operations?|ops|staff|assistant|agent"
    r"|accounts?|any(?:one)?|none|tbd|only|required|optional|string|name|first|last|full|your|the|and|of|for|to|is|not|please|enter)\b")
_NOT_COMPANY = re.compile(
    "^(?:大手|中堅|中小|某|国内|海外|外資系?|日系|老舗|地方|都内|県内|関西|関東|複数|一般|民間|上場|非上場).*"
    "(?:社|企業|メーカー|銀行|機関|業者|ベンダー|店|チェーン|グループ|省庁|自治体|ブランド|キャリア)$"
    r"|^(?:東京|大阪|京都|名古屋|横浜|福岡|札幌|仙台|神戸|広島|都内|関東|関西|九州|北海道|沖縄|日本|米国|中国|韓国|シンガポール|ベトナム|アメリカ)$")


def _is_field_word(v):
    return v.strip(" *").lower() in FIELD_WORDS


def person_prefix(v, level):
    """値の先頭で人名にあたる長さ。人名の形でなければ 0

    level 2 は「氏名」、1 は「担当者」、0 は「名前」。上ほど、苗字だけや珍しい苗字も認める。
    """
    v = v.rstrip()
    if _is_field_word(v) or _NOT_VALUE.search(v) or sample_person(v) or _NOT_SAMA_KANA.search(v) or _NOT_EN_NAME.search(v):
        return 0
    plain = v.translate(VARIANTS)
    m = re.match("([" + KJ + "]{1,4}) ([" + KJ + "ぁ-んァ-ヴー]{1,6})", plain)
    if m:
        known = m.group(1) in SURNAMES or m.group(1) in SURNAMES_ONE
        if known or (level and not _NOT_ORG.search(m.group(1)) and not _is_field_word(m.group(2))):
            return m.end()
    run = re.match("[" + KJ + "]+", plain)
    if run and _name_length(run.group(0)):
        return _name_length(run.group(0))
    mixed = _KANA_GIVEN.search(plain) if level else None
    if mixed and mixed.start() == 0 and mixed.group(1) in SURNAMES:
        return len(v)
    if level and (re.match(r"[ァ-ヴー]{2,8}[ ・][ァ-ヴー]{2,10}(?= |$)", v) or re.match(r"[ぁ-ん]{2,6} [ぁ-ん]{2,6}$", v)
                  or re.match(r"[A-Z][A-Za-z'\-]+(?: [A-Z][A-Za-z'.\-]*){1,2}$", v)):
        return len(v)
    if level == 2 and re.match("(?:[" + KJ + "]{2,5}|[ァ-ヴー]{4,14}|[ぁ-ん]{4,12})(?:様|さん|殿)?$", v):
        return len(v)
    return 0


def company_value(v):
    """会社名の欄に書かれた値が、社名として通るか"""
    core = strip_corp(v)
    if (not 2 <= len(core) <= 40 or _is_field_word(core) or _NOT_VALUE.search(core) or placeholder_name(core)
            or _DEPT_ONLY.match(core) or _NOT_COMPANY.search(core)):
        return False
    if re.search("[" + KJ + KT + "]|[ぁ-ん]{3}", core):
        return True
    return re.match(r"[A-Z][A-Za-z0-9&'.\-]+(?: [A-Z0-9&][A-Za-z0-9&'.\-]*){0,4}$", core) is not None


_KANA_NAME_AFTER = re.compile(  # 「名義 ホリウチ ケンジ」。区切り記号のないラベルは、カナのフルネームのときだけ信じる
    r"(?:名義人?|氏名|お名前|(?:氏名)?(?:カナ|フリガナ|ふりがな)|契約者名?|担当者名?) {1,3}([ァ-ヴー]{2,8} [ァ-ヴー]{2,8})(?![ァ-ヴー])")


# 「取引先: 架空商事、カクウペイ」の 2 社目から。ひらがなを含む値は文の続きとみなす
_NEXT_COMPANY = re.compile(
    r" ?[、,/] ?(?!" + _CORP_EN + r"(?![A-Za-z]))([A-Z][A-Za-z0-9&'.\-]+(?: [A-Z][A-Za-z0-9&'.\-]*){0,3}|[" + NM + r"]{2,30})(?=[\s、,/。(]|$)")


def detect_labels(text):
    found = [(m.start(1), m.end(1), "person") for m in _KANA_NAME_AFTER.finditer(text)
             if not (_is_field_word(m.group(1)) or _NOT_SAMA_KANA.search(m.group(1)))]
    for m in _LABEL.finditer(text):
        value, start = m.group("v").rstrip(" *_"), m.start("v")
        if m.group("more"):  # 「会社名: 架空商事 担当: …」の、次の項目名を切り落とす
            value = value.rsplit(" ", 1)[0].rstrip() if " " in value else ""
        if m.group("co"):
            n = person_prefix(value, 0)
            if n:
                found.append((start, start + n, "person"))
            elif company_value(value):
                found.append((start, start + len(value), "company"))
                after = _NEXT_COMPANY.match(text, start + len(value))
                while after:
                    if company_value(after.group(1)) and re.search("[" + KT + "]{3}|[A-Z]|" + _ORG_END.pattern, after.group(1)):
                        found.append((after.start(1), after.end(1), "company"))
                    after = _NEXT_COMPANY.match(text, after.end())
            continue
        n = person_prefix(value, 2 if m.group("p2") else 1 if m.group("p1") else 0)
        if n:
            found.append((start, start + n, "person"))
    for m in _QUOTED_PAIR.finditer(text):
        key, value = m.group(1), m.group(3)
        if value.isascii():
            continue
        n = person_prefix(value, 0) if _KEY_PERSON.search(key) or _KEY_COMPANY.search(key) else 0
        if n:
            found.append((m.start(3), m.start(3) + n, "person"))
        elif _KEY_COMPANY.search(key) and company_value(value):
            found.append((m.start(3), m.end(3), "company"))
    return found


_CSV_CELL = {
    ",": re.compile(r'(?:^|(?<=,))[ \t]*(?:"((?:[^"]|"")*)"|([^,]*))'),
    "\t": re.compile(r'(?:^|(?<=\t)) *(?:"((?:[^"]|"")*)"|([^\t]*))'),
}


def _cells(line, sep):
    """[(行内の位置, 値)]。引用符で囲まれた CSV のセルも扱う"""
    if sep != "|" and '"' in line:
        return [(m.start(m.lastindex), m.group(m.lastindex)) for m in _CSV_CELL[sep].finditer(line)]
    out, pos = [], 0
    for part in line.split(sep):
        out.append((pos + len(part) - len(part.lstrip()), part.strip()))
        pos += len(part) + 1
    if sep == "|":
        out = out[1 if not out[0][1] else 0:len(out) - (1 if not out[-1][1] else 0)]
    return out


# ソースコードの引数や配列（`"password", max_length=100,`）を表の見出しと取り違えないための条件
_PLAIN_CELL = re.compile(r"[\w .#/\-]+$")
_LOGIN_COLUMN = re.compile(r"(?i)(?:^|[\W_])(?:id|user\w*|login|account|e?-?mail|url|host|site|service)(?:[\W_]|$)"
                           r"|ユーザ|アカウント|ログイン|サービス|サイト|メール|氏名|名前|社員|接続先")


def _is_header(cells, sep):
    if any(len(c) > 24 or re.search(r"[=;{}<>$]", c) for c in cells):
        return False
    return sep != "," or any(not c.isascii() for c in cells) or all(_PLAIN_CELL.match(c) for c in cells)


def _column_role(name):
    name = re.sub(r" ?\([^)]*\)", "", name.strip(" \"'*#")).replace("_", " ").strip().lower()
    for role, pat in _ROLES:
        if pat.match(name):
            return role
    return None


def _table_value(role, v, clients=False):
    """(値の先頭からの長さ, ルール)。clients は会社名の列もある表かどうか"""
    if not v or _is_field_word(v):
        return None
    if clients and role == "person1" and (v.translate(VARIANTS) in SURNAMES or v in SURNAMES_ONE):
        return len(v), "person"  # 顧客一覧の「担当者」は苗字だけのことが多い
    if role == "company":
        n = person_prefix(v, 0)
        return (n, "person") if n else (len(v), "company") if company_value(v) else None
    if role == "birthdate":
        return (len(v), role) if re.match(_DATE + "$", v) and not dummy_date(v) else None
    if role == "password":
        return (len(v), role) if looks_secret(v, "pw", True) else None
    n = person_prefix(v, {"person2": 2, "person1": 1}.get(role, 0))
    if not n and role == "name" and re.match("[" + KJ + "]{1,4}$", v) and not _NOT_VALUE.search(v):
        n = len(v)
    return (n, "person") if n else None


def detect_tables(text):
    """見出しのある表（CSV / 表計算からの貼り付け / Markdown）を、列の意味に沿って調べる

    顧客一覧の貼り付けでは、氏名や社名の 1 つ 1 つに「様」も「株式会社」も付いていない。
    見出しだけが手がかりになる。
    """
    found, pairs, offset = [], [], 0
    table, previous, misses = None, {}, 0

    def flush():
        # 「会社名 ⇥ 架空商事」を縦に並べた 2 列の表
        if len(pairs) >= 2:
            clients = any(role == "company" for role, _, _ in pairs)
            for role, at, value in pairs:
                hit = role and _table_value(role, value, clients)
                if hit:
                    found.append((at, at + hit[0], hit[1]))
        del pairs[:]

    for line in text.split("\n") + [""]:
        start, offset = offset, offset + len(line) + 1
        counts = dict((sep, line.count(sep)) for sep in "\t|," if sep in line) if len(line) < 20000 else {}
        if not line.strip():
            table, previous = None, {}
            flush()
            continue
        if table:
            sep, width, roles = table
            clients = any(r == "company" for _, r in roles)
            cells = _cells(line, sep) if sep in counts else []
            if abs(len(cells) - width) <= 1:
                misses = 0
                for i, role in roles:
                    hit = _table_value(role, cells[i][1], clients) if i < len(cells) else None
                    if hit:
                        at = start + cells[i][0]
                        found.append((at, at + hit[0], hit[1]))
            else:
                misses += 1
                if misses > 5:
                    table = None
        for sep, n in counts.items():
            cells = _cells(line, sep) if n <= 200 and (n <= 3 or previous.get(sep) != n) else []
            if len(cells) == 2 and sep != "," and (_column_role(cells[0][1]) or _is_field_word(cells[0][1])):
                pairs.append((_column_role(cells[0][1]), start + cells[1][0], cells[1][1]))
            if table or previous.get(sep) == n or len(cells) < 2 or not _is_header([c[1] for c in cells], sep):
                continue
            roles = [(i, _column_role(c[1])) for i, c in enumerate(cells)]
            personal = sum(1 for c in cells if _PERSONAL_COLUMN.match(c[1])) >= 2
            login = any(_LOGIN_COLUMN.search(c[1]) for c in cells)
            roles = [(i, r) for i, r in roles if r and (r != "name" or personal) and (r != "password" or login)]
            if roles:
                table, misses = (sep, len(cells), roles), 0
                break
        previous = counts
    return found


DETECTORS = (detect_secrets, detect_passwords, detect_url_secrets, detect_wallets, detect_personal,
             detect_person, detect_company, detect_labels, detect_tables, detect_confidential)


FAILED = []  # 途中で失敗した検出器。利用者に知らせる。


def detect(body):
    """Return [(start, end, rule)] for every candidate in the normalised text."""
    found = []
    del FAILED[:]
    for detector in DETECTORS:
        try:
            found += detector(body)
        except Exception as exc:  # 1 つの検出器の不具合で、残りの検査まで止めない
            FAILED.append("{} ({})".format(detector.__name__, exc.__class__.__name__))
    return found


# ------------------------------------------------------ client dictionaries
#
# 実際の顧客名は、このリポジトリにも設定ファイルにも書かない。手元の PC にある辞書
# （~/.claude/pii-guard/dictionaries/*.txt）だけに置く。ファイル名がルールの id になる。
#
#   # label: 顧客名
#   株式会社架空商事 | KAKUU | kakuu.example     1 行 1 社、| で別名
#   ?アルファ                                    ? は「アルファ様」「アルファ社」のような文脈でだけ止める

_IGNORED = frozenset(" \t\r\n\u3000\u00a0-\u2010\u2011\u2012\u2013\u2014\u2015\u2212_・･·.．'\u2019\u2018`´"
                     "\u200b\u200c\u200d\ufeff\u00ad")
_DAKUTEN = {"ﾞ": "\u3099", "\u3099": "\u3099", "゛": "\u3099", "ﾟ": "\u309a", "\u309a": "\u309a", "゜": "\u309a"}


class _FoldTable(dict):
    """str.translate に渡す表。初めて見た文字だけ計算する"""

    def __missing__(self, code):
        ch = chr(code)
        folded = "" if ch in _IGNORED else "".join(
            c for c in unicodedata.normalize("NFKC", ch).translate(VARIANTS).casefold() if c not in _IGNORED)
        self[code] = folded
        return folded


_FOLD = _FoldTable()


class Folded(object):
    """表記ゆれをたたんだ文字列と、元の位置への対応

    全角/半角、大文字/小文字、異体字、空白や中黒の有無の違いを吸収する。
    「髙橋　恵介」と「高橋恵介」、「ＫＡＫＵＵ－ＰＡＹ」と「KakuuPay」が同じになる。
    """

    def __init__(self, text):
        self.pieces = None
        if any(mark in text for mark in _DAKUTEN):  # 半角カナの濁点（ﾍﾟ）は前の文字と合わせる
            self.pieces = []
            for ch in text:
                joined = ""
                if ch in _DAKUTEN:
                    at = len(self.pieces) - 1
                    joined = unicodedata.normalize("NFC", self.pieces[at] + _DAKUTEN[ch]) if at >= 0 else ""
                    if len(joined) == 1:
                        self.pieces[at] = joined
                self.pieces.append("" if ch in _DAKUTEN else _FOLD[ord(ch)])
        self.source = text
        self.text = "".join(self.pieces) if self.pieces is not None else text.translate(_FOLD)
        self.ends = None

    def origin(self, at):
        """たたんだ文字列の at 文字目が、元の何文字目だったか"""
        if self.ends is None:
            pieces = self.pieces if self.pieces is not None else map(_FOLD.__getitem__, map(ord, self.source))
            self.ends = list(accumulate(map(len, pieces)))
        return bisect_right(self.ends, at)


def fold(text):
    return Folded(text).text


_CORE_KEYS = {}


def core_key(name):
    """法人格を外してたたんだ名前。同じ名前が何万回も出る表のために覚えておく"""
    key = _CORE_KEYS.get(name)
    if key is None:
        key = _CORE_KEYS[name] = fold(strip_corp(name))
    return key


def dictionary_files(cfg):
    """[(ルール id, パス)] と、設定に書かれているのに使えないものの [(パス, 理由)]"""
    files, unusable = [], []
    for i, path in enumerate([DICT_DIR] + list(cfg.get("dictionaries") or [])):
        if os.path.isfile(path):
            files.append((os.path.splitext(os.path.basename(path))[0], path))
            continue
        try:
            names = sorted(n for n in os.listdir(path) if n.endswith(".txt") and not n.startswith("."))
            files += [(n[:-4], os.path.join(path, n)) for n in names]
        except (FileNotFoundError, NotADirectoryError):
            if i:  # 標準の置き場所は、辞書を作るまでないのがふつう
                unusable.append((path, "見つかりません" if lang() == "ja" else "not found"))
        except (OSError, ValueError) as exc:  # 権限がないなど。ここで落ちると、辞書以外の検査まで止まる
            unusable.append((path, exc.__class__.__name__))
    return files, unusable


def read_text(path):
    with open(path, "rb") as f:
        return decode(f.read())


def decode(data):
    """Excel や各種 SaaS が書き出す文字コードの違いを吸収する"""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("cp932")


def parse_dictionary(text):
    """辞書の本文 → (表示名, [[(名前, 文脈が要るか), ...], ...])"""
    title, entries = None, []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("#"):
            m = re.match(r"#\s*label\s*[:：]\s*(.+)", line)
            title = m.group(1).strip() if m else title
            continue
        aliases = []
        for part in re.split(r"[|｜]", line):
            part = part.strip()
            weak = part[:1] in ("?", "？")
            name = strip_corp(part.lstrip("?？"))
            if len(fold(name)) >= 2:  # 1 文字の名前は、どこにでも現れて役に立たない
                aliases.append((name, weak))
        if aliases:
            entries.append(aliases)
    return title, entries


def load_dictionaries(cfg):
    """辞書を読み、[{"id", "path", "entries"}] と読めなかったものの説明を返す"""
    dictionaries = []
    files, unusable = dictionary_files(cfg)
    for rule, path in files:
        try:
            title, entries = parse_dictionary(read_text(path))
        except (IOError, OSError, ValueError) as exc:
            # 1 つの辞書が壊れていても、ほかの検査は続ける
            unusable.append((path, exc.__class__.__name__))
            continue
        if title or rule not in LABELS:
            CUSTOM_LABELS[rule] = title or rule
        dictionaries.append({"id": rule, "path": path, "entries": entries})
    shown = "顧客辞書 {}（{}）" if lang() == "ja" else "dictionary {} ({})"
    return dictionaries, [shown.format(path, why) for path, why in unusable]


def allowed_names(cfg, dictionaries):
    """allow_names をたたんだもの。辞書に載っている名前なら、その会社の別名もすべて許す"""
    allowed = set(fold(strip_corp(str(n))) for n in cfg.get("allow_names") or [])
    allowed.discard("")
    for d in dictionaries:
        for aliases in d["entries"]:
            keys = set(fold(name) for name, _ in aliases)
            if keys & allowed:
                allowed |= keys
    return allowed


# allow_names の名前（カクウテック）の前後に付いた語から、同じ会社の話か、別の会社の名前（カクウテック商事）かを見分ける
_REGION = ("(?:[東西南北中全]日本|日本|東京|横浜|名古屋|京都|大阪|神戸|広島|福岡|札幌|仙台|北海道|東北|関東|首都圏|北陸|信越|東海|中部|近畿|関西|中国"
           "|四国|北九州|九州|沖縄)")
_UNITS = re.compile(  # 末尾に付いた支社、部署、役職
    "(?: *(?:" + _REGION + "?(?:本社|支社|支店|本店|営業所|事業所|オフィス)|(?:営業|総務|経理|人事|法務|開発|技術|企画|購買|製造|広報|採用|情報システム|システム"
    "|管理|マーケティング)(?:本部|部門?|課|室|係|グループ|チーム|担当)|担当|代表|" + TITLES + "))+$")
_SAME_HEAD = re.compile("(?:" + "|".join(sorted(LEAD_WORDS)) + r"|(?i:at|dear|the|from|to|for|by|with|in|on|of|about|and|or|our|hi|hello|why|contact|join)(?![A-Za-z])| )*\Z")
_SAME_TAIL = re.compile(
    r"^社$|^の|(?:チーム|メンバー|スタッフ|オフィス|センター|ビル|サイト|ページ|ブログ|ニュース|リリース|ポリシー|ガイド(?:ライン)?|マニュアル|ルール|レポート"
    r"|アカウント|チャンネル|FAQ|LINE|ロゴ|バナー|ポスター|パンフレット|ブック|スライド|テンプレート|カレンダー|セミナー|ウェビナー|イベント|キャンペーン"
    r"|プロジェクト|インターン(?:シップ)?|エンジニア|デザイナー|ビジョン|ミッション|バリュー|(?<=[" + KJ + r"])グループ"
    r"|(?i:(?<![A-Za-z])(?:team|office|members?|staff|blog|website|site|page|policy|guidelines?|logo|hq|headquarters|careers?)))$")
# 漢字は会社らしい語だけ、カタカナと英字は _SAME_TAIL 以外のすべてを、別の会社とみなす
_OTHER_TAIL = re.compile(
    "(?:" + _ORG_WORD + "|" + _REGION + "|販売|貿易|通商|総研|総業|商工|信託|警備|保障|製[鋼鉄紙粉糖]|海運|牧場|(?<![本支全当自同会])社|(?<![本支])店"
    "|(?<![住場箇業張])所|[工興産鉱]業所|[園院館組堂屋]|[" + KT + "A-Za-z0-9ぁ-ん])$"
    "|^(?:企画|開発|技術|技術開発|情報|製造|教育|人材|広告|投資|福祉|介護|医療|農業|環境|電子|化成)$"
    "|^(?:商事|物産|商会|商店|工業|興業|産業|製作所|製薬|製菓|電機|電工|銀行|証券|損保|地所|建設|不動産|ホールディングス|パートナーズ|ソリューションズ|システムズ"
    "|テクノロジーズ?|フーズ|キャピタル|ジャパン|インターナショナル|コーポレーション|インダストリーズ?|コンサルタンツ|ロジスティクス)|[、,/&]")


def same_company(raw, after, allowed):
    """raw が allow_names の会社そのものか、それに部署や文書の名前が付いただけか

    「カクウテック」を許しても、名前を含むだけの別の会社（カクウテックサービス、日本カクウテック）は許さない。
    after は raw の続き。社名の範囲は部署名の手前で切れているので、つなげて読む（福岡 + 支社）。
    """
    key = core_key(raw)
    if key in allowed:
        return True
    for name in allowed:
        if len(name) < 3 or name not in key:
            continue
        folded = Folded(raw)
        at = folded.text.find(name)
        head, tail = raw[:folded.origin(at)], raw[folded.origin(at + len(name) - 1) + 1:]
        tail = re.sub(r"(?:,? +|,)(?:" + _CORP_EN + r"|Co\.?)$", "", CORP_RE.sub("", tail))
        cut = _CO_CUT.match(after)
        if cut and re.search("[社店部課室]$|グループ$", cut.group(0)):
            tail += cut.group(0)
        tail = _UNITS.sub("", tail).strip(" 　.・:：-()（）「」")
        other = _OTHER_TAIL.search(tail)
        if _SAME_HEAD.match(CORP_RE.sub("", head)) and (not other or (other.end() == len(tail) and _SAME_TAIL.search(tail))):
            return True
    return False


def index_dictionaries(dictionaries, allowed=()):
    """先頭 2 文字 → ([長さ（長い順）], {たたんだ名前: (ルール, 会社の番号, 文脈が要るか, 1 語の英字か)})"""
    index = {}
    for d in dictionaries:
        source = d.get("path") or d["id"]  # clients.txt が 2 か所にあっても、別の会社に同じ番号を付けない
        for number, aliases in enumerate(d["entries"]):
            keys = [(fold(name), weak, name) for name, weak in aliases]
            if any(key in allowed for key, _, _ in keys):
                continue
            for key, weak, name in keys:
                terms = index.setdefault(key[:2], {})
                if key not in terms or (terms[key][2] and not weak):
                    solid = re.match(r"[!-~]+$", name) is not None and not re.search(r"[\s.\-_]", name)
                    terms[key] = (d["id"], (source, number), weak, solid)
    return dict((head, (sorted(set(map(len, terms)), reverse=True), terms)) for head, terms in index.items())


def _kind(ch):
    if ch.isdigit():
        return "digit"
    if "ァ" <= ch <= "ヺ" or ch == "ー" or "ｦ" <= ch <= "ﾟ":
        return "kana"
    return "latin" if ch.isalpha() and ord(ch) < 0x250 else ""


def _edge(a, b):
    """a|b の間で名前が始まる／終わることができるか（英単語やカタカナ語の一部を拾わない）"""
    if not a or not b or _kind(a) != _kind(b) or not _kind(a):
        return True
    return _kind(a) == "latin" and a.islower() and b.isupper()   # getKakuuClient


_AFTER_WEAK = re.compile(
    r" ?(?:" + _CORP + r"|" + _CORP_EN + r"(?![A-Za-z])|-?(?:san|sama)(?![a-z])|様|さま|さん|殿|氏|御中|社(?![内員長会宅屋外名用風交歴債是訓章報])"
    r"|(?:と|から|へ|より|側|向け)?の?(?:案件|商談|定例|契約|見積|請求|発注|受注|提案|議事録|NDA|キックオフ|ヒアリング|打ち?合わ?せ"
    r"|MTG|担当|代表|監査(?:報告|レポート|案件))|" + TITLES + r")")
_BEFORE_WEAK = re.compile(
    r"(?:" + _CORP + r"|(?:顧客|取引先|お客様|得意先|クライアント|発注元|請求先|納品先|会社名?)(?:名|の|は|が|:|=|「|『| ){0,3}) ?$")


def detect_dictionary(body, index, folded):
    if not index:
        return []
    found, text = [], folded.text
    i, last = 0, len(text) - 1
    while i < last:
        entry = index.get(text[i:i + 2])
        i += 1
        if entry is None:
            continue
        for length in entry[0]:
            # 本文の末尾では切り出しが短くなり、別の短い名前に一致してしまうので、長さも見る
            term = entry[1].get(text[i - 1:i - 1 + length]) if i + length - 2 <= last else None
            if term is None:
                continue
            rule, _, weak, solid = term
            start, end = folded.origin(i - 1), folded.origin(i + length - 2) + 1
            piece = body[start:end]
            if not _edge(body[start - 1:start] if start else "", piece[0]) or not _edge(piece[-1], body[end:end + 1]):
                continue
            if piece.count("\n") > 1 or (solid and re.search(r"[\s.]", piece)):
                continue  # 英単語 1 語の名前が、別々の 2 語にまたがって一致しただけ
            if weak and not (_AFTER_WEAK.match(body, end) or _BEFORE_WEAK.search(body[max(0, start - 24):start])):
                continue
            # 「株式会社」だけが残らないように、隣の法人格もまとめて隠す
            before = _CORP_BEFORE.search(body[max(0, start - 16):start])
            after = _CORP_AFTER.match(body, end)
            found.append((before.start() + max(0, start - 16) if before else start, after.end() if after else end, rule))
            i += length - 1
            break
    return found


_CORP_BEFORE = re.compile(_CORP + r" ?\Z")
_CORP_AFTER = re.compile(" ?" + _CORP)


def repeated_names(text, findings, index):
    """見つかった社名と氏名を、同じ本文の中でもう一度探すための辞書

    題名の「架空商事様」だけを隠して、本文の「架空商事」を残さないため。
    """
    companies, people, surnames, confirmed = {}, {}, set(), []
    for rule, name in dict.fromkeys((rule, text[start:end]) for start, end, rule in findings):
        key = core_key(name) if index or rule in ("company", "person") else ""
        term = index.get(key[:2], ((), {}))[1].get(key) if index else None
        if term and term[2] and len(key) > 2:  # 「?」付きの顧客名も、文脈から顧客と分かった本文ではすべて隠す
            confirmed.append({"id": term[0], "entries": [[(name, False)]]})
        name = strip_corp(name)
        if rule == "company" and len(key) >= 2:
            companies.setdefault(key, [(name, needs_context(name))])
        elif rule == "person" and len(key) >= 2:
            # 「Mr. Smith」の Smith だけでは、別の語の一部かもしれない
            entry = people.setdefault(key, [(name, len(key) < 3 or re.match(r"[A-Za-z]+$", name) is not None)])
            n = next((n for n in (3, 2) if len(key) > n and key[:n] in SURNAMES), 0)
            if n and len(entry) == 1:
                entry.append((key[:n], True))  # 「高橋 恵介」が出てきた本文の「高橋さん」
                surnames.add(key[:n])
    people = dict((key, entry) for key, entry in people.items() if key not in surnames)
    return confirmed + [{"id": "company", "entries": list(companies.values())},
                        {"id": "person", "entries": list(people.values())}]


# --- 顧客一覧の取り込み（--import-clients）

_COMPANY_HEADERS = re.compile(
    r"(?i)^(?:company(?: ?name)?|client(?: ?name)?|customer(?: ?name)?|account(?: ?name)?|organi[sz]ation(?: ?name)?"
    r"|(?:お客様|取引先|顧客|企業|法人|契約先|請求先|得意先|クライアント|会社|社|御社|貴社|団体|組織|屋号)(?:会社)?(?:正式)?(?:名称?|名)?)$")
_CONTACT_HEADERS = re.compile(
    r"(?i)^(?:pic(?: ?name)?|contact(?: ?(?:name|person))?|full ?name|(?:先方|顧客|お客様|取引先)?(?:ご)?担当者?(?:様)?(?:氏)?名"
    r"|(?:先方|顧客|お客様|取引先)(?:ご)?担当者?|担当者|ご担当者?様?|お?名前|氏名|代表者(?:氏)?名?|窓口(?:担当者?)?)$")
_SITE_HEADERS = re.compile(r"(?i)^(?:(?:会社|企業|公式|コーポレート)?(?:url|hp|web ?サイト|サイト|ホームページ)|(?:company |official )?(?:url|web ?site|domain|homepage)|ドメイン)$")
_SITE = re.compile(r"(?i)^\s*(?:https?://)?(?:www\.)?([a-z0-9\-]+(?:\.[a-z0-9\-]+)*\.[a-z]{2,})(?=[/\s?#:]|$)")
# 会社の持ち物ではない場所（URL の列に、資料や SNS へのリンクが入っていることもある）
_SHARED_SITE = re.compile(
    r"(?i)(?:^|\.)(?:google|notion|github|gitlab|twitter|x|linkedin|facebook|instagram|youtube|medium|note|wantedly|linktr|discord|t|bit|slack"
    r"|dropbox|box|figma|canva|studio|wixsite|jimdofree|amebaownd|wordpress|vercel|netlify|herokuapp|peraichi)\.(?:com|co\.jp|jp|so|site|me|ee|gg|gle|ly|io|app|net)$")
_NAME_HEADER = re.compile(r"(?i)^(?:name|名称|名前)$")
_NOT_CLIENT = re.compile(
    r"(?i)^(?:[\W_\d]*|.*(?:テスト|サンプル|ダミー).*|test\w*|sample\w*|dummy\w*|n/?a|tbd|none|null|untitled|unknown|new|other|others"
    r"|なし|無し|未定|不明|無題|新規|その他|個人|匿名|同上|社内|自社)$")
FREE_MAIL = frozenset((
    "gmail.com googlemail.com yahoo.co.jp yahoo.com ymail.ne.jp outlook.com outlook.jp hotmail.com hotmail.co.jp live.jp live.com "
    "msn.com icloud.com me.com mac.com docomo.ne.jp ezweb.ne.jp au.com softbank.ne.jp i.softbank.jp nifty.com biglobe.ne.jp ocn.ne.jp "
    "so-net.ne.jp plala.or.jp dion.ne.jp excite.co.jp qq.com 163.com 126.com naver.com daum.net hanmail.net proton.me protonmail.com "
    "pm.me tutanota.com gmx.com gmx.de aol.com mail.com zoho.com yandex.ru mail.ru duck.com privaterelay.appleid.com"
).split())
# 社名として登録されていても、ふつうの会話に頻繁に出る語。文脈があるときだけ止める。
COMMON_NAMES = frozenset((
    "alpha beta gamma delta omega sigma zero one first next nova orbit apollo atlas bridge gate gateway port portal hub link node core base "
    "stack block chain coin token wallet swap stake vault pool farm yield trade market exchange pay bank cash gold silver diamond crystal "
    "ocean sky star sun moon earth world planet galaxy space cloud rain storm wave river forest tree leaf root seed flower rose lion tiger "
    "eagle falcon wolf bear bull fox panda dragon phoenix unicorn pixel frame canvas studio lab labs works design craft art music sound voice "
    "video movie photo game play sport health care life mind smart bright light spark fire flame ice snow water air wind energy power green "
    "blue red black white orange apple focus scope vision view point line circle square cube prism signal pulse echo sync flow stream spring "
    "summer genesis pioneer explorer compass anchor harbor island summit peak tower castle crown king queen knight guardian shield sword arrow "
    "hammer tool key lock safe trust secure proof audit guard sentinel oracle graph index table matrix vector neural quantum crypto digital "
    "mobile social local global universal general standard premium prime pro max plus ultra super mega micro nano mini open free public private "
    "direct instant rapid swift turbo boost launch start scale growth rise future mission impact value quality simple easy magic dream hope "
    "love peace joy happy lucky fortune victory champion hero legend story book page note paper letter mail message chat talk meet team group "
    "club community network union alliance partner friend family home house room office shop store cart order ticket pass card gift box "
    "google microsoft amazon aws meta facebook instagram twitter openai anthropic claude github gitlab docker slack notion figma linear vercel "
    "stripe paypal shopify salesforce ibm intel nvidia adobe zoom discord telegram yahoo rakuten softbank sony toyota honda nintendo "
    "bitcoin ethereum polygon solana avalanche arbitrum optimism binance coinbase metamask chainlink uniswap aave compound ripple cardano "
    "polkadot cosmos near aptos sui starknet zksync scroll linea blast mantle celo tezos hedera filecoin opensea alchemy infura openzeppelin "
    "hardhat foundry truffle remix graph safe "
    "日本 東京 大阪 京都 名古屋 横浜 神戸 福岡 札幌 仙台 広島 沖縄 渋谷 新宿 銀座 北海道 関東 関西 九州 銀行 商事 建設 不動産 病院 大学 "
    "システム テクノロジー デザイン サポート サービス マーケット ネットワーク グループ パートナー ブリッジ ゲート ポータル ビジョン ミッション "
    "未来 希望 共創 地域 世界 楽天 任天堂 日立 富士通 東芝 トヨタ ホンダ ソニー パナソニック ヤフー グーグル アマゾン アップル ドコモ メルカリ "
    "ソフトバンク マイクロソフト ビットコイン イーサリアム ポリゴン ソラナ "
    "ファースト ネクスト オービット ブリッジ プラットフォーム ソリューション ソリューションズ コンサルティング マーケティング "
    "イノベーション クリエイティブ エンジニアリング テクノロジーズ パートナーズ ホールディングス コミュニティ インターナショナル "
    "エンターテインメント グローバル デジタル クラウド セキュリティ インフィニティ ダイヤモンド クリスタル ユニコーン フェニックス "
    "ドラゴン ギャラクシー ユニバース プラネット オーシャン フォレスト ストリーム シンフォニー ハーモニー レジェンド チャンピオン "
    "フロンティア パイオニア コンパス アドバンス スタンダード プレミアム プロジェクト スタートアップ スタジオ ファクトリー"
).split())


def _english_words():
    """OS に英単語の一覧があれば使う（macOS には標準で入っている）"""
    try:
        with open("/usr/share/dict/words", "r", encoding="utf-8", errors="ignore") as f:
            return frozenset(w.strip().lower() for w in f)
    except (IOError, OSError):
        return frozenset()


def needs_context(name, words=frozenset()):
    """それだけでは社名と言い切れない短い名前や、ふつうの単語か"""
    key = fold(name)
    if key in COMMON_NAMES or name.lower() in words:
        return True
    if re.match(r"[!-~]+$", key):
        return len(key) <= 3
    if re.match("[ァ-ヴー]+$", key):
        return len(key) <= 4
    if re.match("[ぁ-んー]+$", key):
        return len(key) <= 4
    return len(key) <= 2


def client_aliases(cell, words=frozenset()):
    """会社名のセル → [辞書に書く表記]。改行・スラッシュ・カッコ書きは別名として扱う"""
    cell = re.sub(r"https?://\S+|" + EMAIL_RE.pattern, " ", cell.replace("（", "(").replace("）", ")"))
    cell = re.sub(r"\((株|有|同)\)", lambda m: {"株": "株式会社", "有": "有限会社", "同": "合同会社"}[m.group(1)], cell)
    out, seen = [], set()

    def add(name, trusted):
        name = re.sub(r"\s+", " ", name).strip(" 　・,、-:：/")
        name = re.sub(r"(?:様|御中|さま)$", "", name).strip()
        core = strip_corp(name)
        key = fold(core)
        if len(key) < 2 or len(core) > 60 or _NOT_CLIENT.match(core) or key in seen:
            return
        seen.add(key)
        weak = needs_context(core, words) or not trusted
        out.append(("?" if weak else "") + name.replace("|", " "))

    for n, part in enumerate(p for p in re.split(r"[\n\r/／|｜]+", cell) if p.strip()):
        main = re.sub(r"\([^()]*\)", " ", part)
        official = CORP_RE.search(main) is not None
        # 2 つ目以降やカッコの中は、案件の種類やメモのことも多い。社名らしいものだけ残す。
        if n == 0 or official or len(fold(main)) >= 5:
            add(main, True)
        for note in re.findall(r"\(([^()]{2,40})\)", part):
            former = re.match(r"\s*(?:旧社名|旧称|旧|元|現|通称|略称|屋号)\s*[:：]?\s*(.+)", note)
            if former:
                add(former.group(1), True)
            elif CORP_RE.search(note):
                add(note, True)
            elif re.match(r"[A-Z][A-Za-z0-9&.\- ]{4,}$", note):
                add(note, False)
    return out


def contact_aliases(cell):
    """担当者のセル → [氏名]。苗字だけのものは、社内の同姓まで止めてしまうので登録しない"""
    cell = re.sub(EMAIL_RE.pattern + r"|https?://\S+|[+0-9][0-9\- ]{8,}", "\n", cell.replace("（", "(").replace("）", ")"))
    out = []
    for part in re.split(r"[\n\r,、，/／;；&＆・](?![ァ-ヴー]{2,}$)|\s{2,}", re.sub(r"\([^()]*\)", " ", cell)):
        name = re.sub(r"\s+", " ", part.replace("\u3000", " ")).strip(" -:：")
        name = re.sub(r"^(?:" + TITLES + r"|代表|担当|[^\s]{1,12}(?:部|課|室))\s+", "", name)
        name = re.sub(r"\s*(?:様|さん|さま|氏|殿|くん|君|ちゃん|代表|" + TITLES + r")$", "", name).strip()
        key = fold(name)
        if _is_field_word(name) or _NOT_CLIENT.match(name) or _NOT_VALUE.search(name) or sample_person(name):
            continue
        if re.match(r"[A-Za-zÀ-ɏ'.\- ]+$", name):
            words = name.split()
            if len(words) >= 2 and len(key) >= 5:
                out.append(name + ("|" + " ".join(reversed(words)) if len(words) == 2 else ""))
            elif len(key) >= 4:
                out.append("?" + name)
        elif re.match("[" + KJ + KT + "ぁ-ん・ ]+$", name) and key not in SURNAMES:
            if " " in name or "・" in name:
                if 2 <= len(key) <= 16:
                    out.append(("?" if len(key) == 2 else "") + name)
            elif re.match("[" + KJ + "ぁ-ん]+$", name):
                if len(key) >= 4 or (len(key) == 3 and key[:2] in SURNAMES):
                    out.append(name)
            elif len(key) >= 4:
                out.append("?" + name)
    return out


def import_rows(rows, company=None, contact=None, contacts=True, words=frozenset()):
    """表の行 → 見出しの判定と、辞書に入れる会社・担当者。ファイルには触れない"""
    rows = [r for r in rows if any(c.strip() for c in r)]

    def clean(h):
        return re.sub(r"\s+", " ", re.sub(r"[*＊:：]|[(（][^)）]*[)）]", "", unicodedata.normalize("NFKC", h))).strip().replace("_", " ")

    def find(header, wanted, pattern):
        for i, h in enumerate(header):
            if (h.strip() == wanted) if wanted else pattern.match(clean(h)):
                return i
        return None

    for at, header in enumerate(rows[:10]):  # 上に題名の行が付いた書き出しもある
        who = find(header, contact, _CONTACT_HEADERS) if contacts else None
        firm = find(header, company, _COMPANY_HEADERS)
        if firm is None and not company:
            # 「Name」だけでは、タスク一覧などと区別できない。担当者の列があるときだけ社名とみなす。
            generic = find(header, None, _NAME_HEADER)
            firm = generic if generic is not None and generic != who and find(header, contact, _CONTACT_HEADERS) is not None else None
        if firm is not None:
            break
    else:
        raise ValueError(", ".join(h.strip() for h in rows[0] if h.strip())[:300] if rows else "")
    if who == firm:
        who = None

    site = find(rows[at], None, _SITE_HEADERS)
    clients, people, domains, skipped = {}, {}, {}, 0
    for row in rows[at + 1:]:
        aliases = client_aliases(row[firm], words) if firm < len(row) else []
        if not aliases:
            skipped += 1
            continue
        key = fold(strip_corp(aliases[0].lstrip("?")))
        entry = clients.setdefault(key, [])
        entry += [a for a in aliases if a not in entry]
        for mail in EMAIL_RE.findall(" ".join(row)):
            domain = mail.rsplit("@", 1)[1].lower()
            if domain not in FREE_MAIL:
                domains.setdefault(domain, set()).add(key)
        url = _SITE.match(row[site]) if site is not None and site < len(row) else None
        if url and not _SHARED_SITE.search(url.group(1)):
            domains.setdefault(url.group(1).lower(), set()).add(key)
        if who is not None and who < len(row):
            for name in contact_aliases(row[who]):
                people.setdefault(fold(name.split("|")[0]), name.replace("|", " | "))
    for domain, keys in domains.items():
        if len(keys) < 3:  # 何社にも出てくるドメインは、自社や紹介元のもの
            for key in keys:
                if domain not in clients[key]:
                    clients[key].append(domain)
    return {"company_header": rows[at][firm].strip(), "contact_header": rows[at][who].strip() if who is not None else None,
            "rows": len(rows) - at - 1, "skipped": skipped,
            "clients": [" | ".join(a) for a in clients.values()], "contacts": list(people.values())}


def read_tables(path):
    """CSV / TSV、またはそれを含む ZIP（Notion の書き出し）→ [(名前, 行のリスト)]"""
    import csv
    import io
    csv.field_size_limit(1 << 24)

    def parse(name, data):
        text = decode(data)
        head = text.split("\n", 1)[0]
        sep = "\t" if name.lower().endswith(".tsv") or head.count("\t") > head.count(",") else ","
        return name, list(csv.reader(io.StringIO(text, newline=""), delimiter=sep))

    def unzip(data, depth):
        import zipfile
        tables = []
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for info in z.infolist():
                if info.file_size > 200 << 20:
                    continue
                name = os.path.basename(info.filename)
                if name.lower().endswith((".csv", ".tsv")):
                    tables.append(parse(name, z.read(info)))
                elif name.lower().endswith(".zip") and depth:
                    tables += unzip(z.read(info), depth - 1)
        return tables

    with open(path, "rb") as f:
        data = f.read()
    if data[:4] == b"PK\x03\x04":
        if path.lower().endswith((".xlsx", ".xlsm")):
            raise ValueError("Excel のファイルは、CSV（UTF-8）で保存し直してください")
        return unzip(data, 2)
    return [parse(os.path.basename(path), data)]


def merge_lines(lines):
    """同じ会社の行を 1 つにまとめる。Notion の ZIP には同じ表が 2 つ入っている"""
    entries = {}
    for line in lines:
        parts = line.split(" | ")
        entry = entries.setdefault(fold(strip_corp(parts[0].lstrip("?"))), [])
        entry += [p for p in parts if p not in entry]
    return [" | ".join(entry) for entry in entries.values()]


def merge_dictionary(path, title, lines):
    """辞書に新しい行だけを足す。手で直した行（? の付け外しや別名）はそのまま残す"""
    text = read_text(path) if os.path.isfile(path) else (
        "# label: {}\n"
        "# このファイルは名簿そのものです。リポジトリに入れたり、AI に読ませたりしないでください。\n"
        "# 1 行 1 件。「|」で別名。先頭の「?」は、前後に「様」「社」「案件」などがあるときだけ止める印。\n"
        "# 「#」で始まる行はコメントです。\n").format(title)
    # 「#」を付けて残した行も「登録済み」とみなす。外した名前が次の取り込みで戻らないように。
    known = set(fold(name) for aliases in parse_dictionary(re.sub(r"(?m)^\s*#+", "", text))[1] for name, _ in aliases)
    fresh = []
    for line in lines:
        parts = [p for p in line.split(" | ") if fold(strip_corp(p.lstrip("?")))]
        keys = [fold(strip_corp(p.lstrip("?"))) for p in parts]
        if keys and keys[0] not in known:
            # 別の会社と同じ別名（共通のドメインなど）だけを除き、会社そのものは必ず登録する
            fresh.append(" | ".join(p for p, k in zip(parts, keys) if k not in known))
            known.update(keys)
    folder = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(folder):
        os.makedirs(folder, 0o700)
    if fresh:
        temp = path + ".tmp"
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text.rstrip("\n") + "\n" + "\n".join(fresh) + "\n")
        os.replace(temp, path)
    return len(fresh), sum(1 for line in fresh if line.startswith("?"))


def run_import(argv):
    """顧客一覧から辞書を作る。画面には件数だけを出し、名前は出さない。

    Claude Code の中から実行されると、出力がそのまま会話に入ってしまうため。
    """
    import argparse
    parser = argparse.ArgumentParser(prog="pii_guard.py --import-clients",
                                     description="顧客一覧の CSV / TSV / Notion の書き出し ZIP から顧客辞書を作る")
    parser.add_argument("files", nargs="+", metavar="FILE")
    parser.add_argument("--company-column", metavar="列名", help="会社名の列（自動で見つからないとき）")
    parser.add_argument("--contact-column", metavar="列名", help="先方担当者の列（自動で見つからないとき）")
    parser.add_argument("--no-contacts", action="store_true", help="担当者名を登録しない")
    parser.add_argument("--output", default=DICT_DIR, metavar="DIR", help="辞書の保存先（既定: %(default)s）")
    args = parser.parse_args(argv)

    words, clients, people, failed = _english_words(), [], [], 0
    for path in args.files:
        try:
            tables = read_tables(os.path.expanduser(path))
        except (IOError, OSError, ValueError, RuntimeError) as exc:
            print("読めませんでした: {}（{}）".format(path, exc if isinstance(exc, ValueError) else exc.__class__.__name__))
            failed += 1
            continue
        used = 0
        for name, rows in tables:
            try:
                got = import_rows(rows, args.company_column, args.contact_column, not args.no_contacts, words)
            except ValueError as exc:
                if len(tables) == 1:
                    print("会社名の列が見つかりません: {}\n  列: {}\n  --company-column で指定してください。".format(name, exc))
                continue
            used += 1
            print("読み込み: {} 行  会社名の列「{}」 / 担当者の列{}".format(
                got["rows"], got["company_header"], "「{}」".format(got["contact_header"]) if got["contact_header"] else "なし"))
            if got["skipped"]:
                print("  対象外: {} 行（空欄やテスト用の名前）".format(got["skipped"]))
            clients += got["clients"]
            people += got["contacts"]
        if not used:
            failed += 1
            if len(tables) != 1:
                print("会社名の列がある表が見つかりません: {}".format(os.path.basename(path)))
    if not clients:
        return 1
    clients, people = merge_lines(clients), merge_lines(people)

    output = os.path.expanduser(args.output)
    for name, rule, lines in (("clients.txt", "clients", clients), ("contacts.txt", "contacts", people)):
        if not lines:
            continue
        added, weak = merge_dictionary(os.path.join(output, name), LABELS[rule][0], lines)
        print("{}: {} 件を追加、{} 件は登録済み{}".format(
            LABELS[rule][0], added, len(lines) - added,
            "（うち {} 件は短い名前や一般的な語なので、文脈があるときだけ止めます）".format(weak) if weak else ""))
    print("保存先: {}".format(output.replace(HOME, "~")))
    print("\n次の 2 つも済ませてください:"
          "\n  1. AI が辞書を読めないようにする。~/.claude/settings.json に追加:"
          "\n     {\"permissions\": {\"deny\": [\"Read(~/.claude/pii-guard/**)\"]}}"
          "\n     Codex を使う場合は、README の「AI に辞書を読ませない」にある設定も追加"
          "\n  2. 読み込み元のファイルは顧客名簿そのものです。不要になったら削除する")
    return 1 if failed else 0


# --------------------------------------------------------- custom rules

# Validators a custom rule can name in "validate". They receive the digits of
# the match, so a rule can demand a checksum instead of trusting its regex.
VALIDATORS = {
    "luhn": luhn_ok,
    "mynumber": mynumber_check_ok,
    "corporate": corporate_check_ok,
}

# id -> display label, filled in by compile_custom_rules() and load_dictionaries().
CUSTOM_LABELS = {}

_FLAG_CHARS = {"i": re.I, "m": re.M, "s": re.S, "x": re.X}


def compile_custom_rules(cfg):
    """Turn the custom_rules config into compiled matchers.

    A bad rule is reported and skipped; it never takes the guard down with it,
    because one engineer's typo must not stop everyone else's prompts.
    """
    compiled = []
    for spec in cfg.get("custom_rules") or []:
        if not isinstance(spec, dict):
            sys.stderr.write("PII Guard: custom rule must be an object, got {!r}\n".format(spec))
            continue
        rid, pattern = spec.get("id"), spec.get("pattern")
        if not rid or not pattern:
            sys.stderr.write("PII Guard: custom rule needs both 'id' and 'pattern': "
                             "{!r}\n".format(spec))
            continue
        flags = 0
        for ch in str(spec.get("flags", "")):
            if ch in _FLAG_CHARS:
                flags |= _FLAG_CHARS[ch]
            else:
                sys.stderr.write("PII Guard: rule {!r}: unknown flag {!r} "
                                 "(use i/m/s/x)\n".format(rid, ch))
        try:
            rx = re.compile(pattern, flags)
        except (re.error, TypeError) as exc:
            sys.stderr.write("PII Guard: rule {!r} has an invalid pattern: {}\n".format(rid, exc))
            FAILED.append("custom_rules: {}".format(rid))
            continue

        req_rx = None
        if spec.get("requires"):
            try:
                req_rx = re.compile(spec["requires"])
            except (re.error, TypeError) as exc:
                sys.stderr.write("PII Guard: rule {!r} has an invalid 'requires': "
                                 "{}\n".format(rid, exc))
                FAILED.append("custom_rules: {}".format(rid))
                continue

        validator = None
        if spec.get("validate"):
            validator = VALIDATORS.get(spec["validate"])
            if validator is None:
                sys.stderr.write("PII Guard: rule {!r}: unknown validator {!r} (available: {})"
                                 "\n".format(rid, spec["validate"], ", ".join(sorted(VALIDATORS))))
                FAILED.append("custom_rules: {}".format(rid))
                continue

        compiled.append({"id": rid, "pattern": rx, "requires": req_rx, "validate": validator})
        CUSTOM_LABELS[rid] = spec.get("label") or rid
        severity = spec.get("severity", "block")
        cfg.setdefault("rules", {}).setdefault(rid, severity if severity in SEVERITIES else "block")
    return compiled


def detect_custom(text, rules):
    found = []
    for rule in rules:
        if rule["requires"] is not None and not rule["requires"].search(text):
            continue
        for m in rule["pattern"].finditer(text):
            if rule["validate"] is not None:
                if not rule["validate"](re.sub(r"\D", "", m.group(0))):
                    continue
            found.append((m.start(), m.end(), rule["id"]))
    return found


# ------------------------------------------------------------------ policy

def apply_policy(text, found, cfg, allowed=()):
    """Drop allow-listed and disabled hits, then merge overlaps.

    重なった範囲は 1 つにまとめて全体を隠す。後から見つかった側を捨てると、はみ出した
    部分が消し残る。表示名は「block > 顧客辞書や独自ルール > 専門的なルール」の順に選ぶ。
    """
    allows = []
    for p in cfg.get("allow_patterns", []):
        try:
            allows.append(re.compile(p))
        except (re.error, TypeError):
            sys.stderr.write("PII Guard: skipping invalid allow_pattern {!r}\n".format(p))

    rules = cfg.get("rules", {})
    passed = set()  # 許可されたメールアドレスの開始位置
    allowed_before = tuple(a + x for a in allowed for x in ("", "の"))

    def after_own_company(start):
        """「自社の高橋です」「株式会社自社 営業部の高橋です」の高橋か"""
        org = _org_before(text, start)
        if org:
            return same_company(text[org[0]:org[1]], text[org[1]:start].lstrip(), allowed)
        before = text[max(0, start - 40):start]
        folded = Folded(before)
        for name in allowed_before:
            if folded.text.endswith(name):
                head = before[:folded.origin(len(folded.text) - len(name))]
                # 「日本カクウテックの高橋」は別の会社の人
                return re.search("(?:^|[^" + NM + "]|" + _CORP + "|" + "|".join(LEAD_WORDS) + ")$", head) is not None
        return False

    def rank(hit):
        start, end, rule = hit
        order = SPECIFICITY.index(rule) if rule in SPECIFICITY else -1  # -1: 独自ルールや独自の辞書
        return (rules.get(rule, "block") != "block", order, start - end)

    def allowed_name(start, end, rule):
        """allow_names の名前か、それに付いた人名（「自社の高橋です」「高橋 <自社のメール>」）"""
        if rule == "person" and passed:
            address = re.match(r"\"? ?<", text[end:end + 3])
            if address is not None and end + address.end() in passed:
                return True
        if not allowed:
            return False
        if rule == "person":
            return core_key(text[start:end]) in allowed or after_own_company(start)
        return same_company(text[start:end], text[end:end + 12], allowed)

    for start, end, rule in found:
        if rule == "email" and any(a.search(text[start:end]) for a in allows):
            passed.add(start)

    marks, groups = [], []
    for start, end, rule in sorted(found):
        if rules.get(rule, "block") == "off" or start >= end:
            continue
        frag = text[start:end]
        if any(a.search(frag) for a in allows):
            continue
        if rule in ("company", "person") and allowed_name(start, end, rule):
            continue  # 辞書の顧客名は、索引を作るときに除いてある
        if rule == "confidential":
            marks.append((start, end, rule))  # 隠す対象ではないので、ほかの範囲と混ぜない
        elif groups and start < groups[-1][1]:
            groups[-1][1] = max(groups[-1][1], end)
            groups[-1][2].append((start, end, rule))
        else:
            groups.append([start, end, [(start, end, rule)]])
    merged = [(start, end, min(hits, key=rank)[2]) for start, end, hits in groups]
    return sorted(merged + sorted(set(marks))[:1])


def _outside(hits, findings):
    """findings の範囲にまだ含まれていないものだけを返す（どちらも位置の順）"""
    spans, i, out = [f for f in findings if f[2] != "confidential"], 0, []
    for hit in hits:
        while i < len(spans) and spans[i][1] < hit[1]:
            i += 1
        if i == len(spans) or spans[i][0] > hit[0]:
            out.append(hit)
    return out


def scan(text, cfg, dictionaries=()):
    allowed = allowed_names(cfg, dictionaries)
    index = index_dictionaries(dictionaries, allowed)
    body = normalize(text)
    folded = Folded(body) if index else None
    found = detect(body) + detect_custom(text, compile_custom_rules(cfg)) + detect_dictionary(body, index, folded)
    findings = apply_policy(text, found, cfg, allowed)

    # 見つかった名前は、同じ本文のほかの場所でも隠す
    again = index_dictionaries(repeated_names(body, findings, index), allowed)
    if again:
        more = _outside(detect_dictionary(body, again, folded or Folded(body)), findings)
        if more:
            findings = apply_policy(text, found + more, cfg, allowed)
    _ENTITIES.clear()
    for _, terms in list(again.values()) + list(index.values()):
        _ENTITIES.update((key, term[1]) for key, term in terms.items())
    return findings


# ------------------------------------------------------------------ output

# たたんだ別名 → 会社の番号。「架空商事」と「KAKUU」を同じ番号でマスクするため。
_ENTITIES = {}


def hint(s):
    """本人が「どれのことか」を思い出せる程度に残した表示"""
    s = s.replace("\n", " ").strip()
    keep = 3 if len(s) >= 12 else 2 if len(s) >= 8 else 1
    if len(s) <= 3:
        return s[:1] + "*" * (len(s) - 1)
    return s[:keep] + "*" * min(len(s) - keep * 2, 8) + s[-keep:]


def mask(text, findings):
    """見つかった箇所をラベルに置き換える

    同じ種類で中身の違うものには番号を振る。「顧客名1 と 顧客名2 を比較して」のように、
    隠したままでも依頼の意味が通るようにするため。
    """
    numbers, keys = {}, []
    for start, end, rule in findings:
        key = core_key(text[start:end])
        key = _ENTITIES.get(key, key)
        keys.append(key)
        seen = numbers.setdefault(rule, {})
        seen.setdefault(key, len(seen) + 1)
    out, pos = [], 0
    for (start, end, rule), key in zip(findings, keys):
        if rule == "confidential":
            continue  # 「社外秘」の文字だけ消して送れるようにはしない
        n = numbers[rule][key] if len(numbers[rule]) > 1 else ""
        out.append(text[pos:start])
        out.append(("[{}{}を削除]" if lang() == "ja" else "[{} {} removed]").format(label(rule), n).replace("  ", " "))
        pos = end
    out.append(text[pos:])
    return "".join(out)


def save_original(text, cfg):
    if not cfg.get("save_blocked_prompt", True):
        return None
    try:
        if not os.path.isdir(STORE_DIR):
            os.makedirs(STORE_DIR, 0o700)
        cutoff = time.time() - float(cfg.get("retention_days", 7)) * 86400
        for name in os.listdir(STORE_DIR):
            p = os.path.join(STORE_DIR, name)
            if os.path.isfile(p) and os.path.getmtime(p) < cutoff:
                os.remove(p)
        path = os.path.join(STORE_DIR, time.strftime("%Y%m%d-%H%M%S") + ".txt")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        return path
    except (IOError, OSError):
        return None


def clipboard_command():
    system = platform.system()
    if system == "Darwin":
        return ["pbcopy"]
    if system == "Windows":
        return ["clip"]
    for cmd in (["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"]):
        if _which(cmd[0]):
            return cmd
    return None


def _which(name):
    for d in os.environ.get("PATH", "").split(os.pathsep):
        p = os.path.join(d, name)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None


def to_clipboard(text, cfg):
    if not cfg.get("copy_masked_to_clipboard", True):
        return False
    cmd = clipboard_command()
    if not cmd:
        return False
    try:
        # xclip や wl-copy は裏で動き続ける。出力を引き継がせると、フックがいつまでも終わらない。
        p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (IOError, OSError):
        return False
    try:
        p.communicate(text.encode("utf-16-le" if cmd == ["clip"] else "utf-8"), timeout=3)
        return p.returncode == 0
    except subprocess.TimeoutExpired:
        p.kill()
        return False
    except (IOError, OSError):
        return False


# 貼り付けた長文を Claude Code が囲むタグ。貼り直すときにまた付くので、クリップボードには入れない。
_PASTED = re.compile(r"</?pasted_content\b[^>\n]*>\n?")


def block_message(text, blocking, findings, cfg, problems=(), host="Claude"):
    counts, samples = {}, {}
    for start, end, rule in blocking:
        counts[rule] = counts.get(rule, 0) + 1
        samples.setdefault(rule, hint(text[start:end]))

    ja = lang() == "ja"
    lines = [("🛑 個人情報・機密情報の可能性があるため、{} への送信を止めました（PII Guard）" if ja
              else "🛑 Blocked before sending to {}: possible sensitive data (PII Guard)").format(host), ""]
    for rule in sorted(counts, key=lambda r: -counts[r]):
        lines.append("  ・{}: {}{}  {}: {}".format(
            label(rule), counts[rule], "件" if ja else "", "例" if ja else "e.g.", samples[rule]))
    lines.append("")

    if "confidential" in counts:
        lines.append("機密の表示がある文書です。名前や番号を隠しても中身は機密のままなので、送ってよい文書か確認してください" if ja
                     else "This looks like a confidential document. Masking names does not change that - check before sending.")
    if any(rule != "confidential" for _, _, rule in findings):
        masked = _PASTED.sub("", mask(text, findings)).strip("\n")
        if to_clipboard(masked, cfg):
            # Codex は止めたあとに入力欄を空にする。Claude Code は元の本文を残す。
            if host == "Codex":
                lines.append("マスク済みの本文をクリップボードにコピーしました。貼り付けて送り直してください" if ja
                             else "A masked copy is on your clipboard - paste it and resend.")
            else:
                lines.append("マスク済みの本文をクリップボードにコピーしました。入力欄に残った元の本文を消してから、貼り直してください" if ja
                             else "A masked copy is on your clipboard - clear the input, paste it back and resend.")
    path = save_original(text, cfg)
    if path:
        lines.append(("元の本文の退避先: " if ja else "Original saved to: ") + path.replace(HOME, "~"))
    marker = cfg.get("bypass_marker", "#pii-ok")
    if marker:
        lines.append(("意図的に送る場合は、本文のどこかに {} を書いて再送してください" if ja
                      else "To send anyway, include {} anywhere in the prompt.").format(marker))
    if problems:
        lines += ["", incomplete_warning(problems)]
    return "\n".join(lines)


def incomplete_warning(problems):
    return (("[PII Guard] 一部の検査ができていません: " if lang() == "ja"
             else "[PII Guard] Some checks did not run: ") + ", ".join(problems))


def failure_message(exc):
    if lang() == "ja":
        text = ("🛑 検査中にエラーが起きたため、送信を止めました（PII Guard）\n\n  {}: {}\n\n"
                "送り直しても止まるときは、Claude Code なら /plugin、Codex なら /hooks で PII Guard を無効にすると送れます")
    else:
        text = ("🛑 Not sent: PII Guard failed while screening this prompt\n\n  {}: {}\n\n"
                "If this keeps happening, turn PII Guard off in /plugin (Claude Code) or /hooks (Codex).")
    return text.format(exc.__class__.__name__, exc)


def warn_message(warning):
    names = sorted(set(label(r) for _, _, r in warning))
    if lang() == "ja":
        return ("[PII Guard] ユーザーのプロンプトに個人情報の可能性がある記述を検出しました: "
                + "、".join(names) + "。作業を続ける前に、送って問題ないか一言確認してください。")
    return ("[PII Guard] The user's prompt may contain sensitive data: "
            + ", ".join(names) + ". Check with them before continuing.")


# -------------------------------------------------------------------- main

# サブエージェントや裏で動かしたコマンドが終わると、Claude Code はその報告も利用者の入力と同じ形で渡してくる。
# 止めても漏えいは防げず（書いたのは AI 自身）、報告が届かなくなって作業が止まるだけなので、検査しない。
REPORT = re.compile(r"\A\s*<task-notification>.*</task-notification>", re.S)


def run_hook():
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except ValueError:
        payload = {}
    text = REPORT.sub("", payload.get("prompt_text") or payload.get("prompt") or "")
    if not text.strip():
        return 0
    text = text.encode("utf-8", "replace").decode("utf-8")  # 壊れた絵文字（片割れのサロゲート）は保存できない

    codex = "turn_id" in payload  # 渡してくるのは Codex だけ
    cfg = load_config((payload.get("cwd") or os.getcwd()) if codex else None)
    if not cfg.get("enabled", True):
        return 0
    marker = cfg.get("bypass_marker", "#pii-ok")
    if marker and marker in text:
        return 0

    dictionaries, problems = load_dictionaries(cfg)
    findings = scan(text, cfg, dictionaries)
    problems += CONFIG_PROBLEMS + FAILED

    rules = cfg.get("rules", {})
    blocking = [f for f in findings if rules.get(f[2], "block") == "block"]
    warning = [f for f in findings if rules.get(f[2], "block") == "warn"]

    if not blocking:
        out = {}
        if warning:
            note = warn_message(warning)
            out = {"systemMessage": note,
                   "hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "additionalContext": note}}
        if problems:
            # 守れていないことに気づけるように、利用者にだけ知らせる
            out["systemMessage"] = "\n".join(x for x in (out.get("systemMessage"), incomplete_warning(problems)) if x)
        if out:
            print(json.dumps(out))  # 日本語は \u 形式で出す。Windows の PowerShell を通ると文字化けするため
        return 0

    try:
        message = block_message(text, blocking, findings, cfg, problems, "Codex" if codex else "Claude")
    except Exception as exc:  # 案内文を作れなくても、送信は必ず止める
        message = "🛑 PII Guard: {} ({})".format(
            ", ".join(sorted(set(label(r) for _, _, r in blocking))), exc.__class__.__name__)
    # 標準出力には何も書かない。JSON を書くと、Claude Code 2.1.76〜2.1.78 は終了コードを見ずに通してしまう。
    sys.stderr.write(message + "\n")
    return 2


# Synthetic credentials used by --selftest. They are assembled at runtime so
# that this repository never contains a literal secret-shaped string: storing
# one would trip GitHub push protection and every credential scanner in CI.
SELFTEST_FIXTURES = {
    "slack": "xox" + "b-123456789012-abcdefghijklmnop",
    "github": "gh" + "p_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
    "anthropic": "sk-" + "ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
    "aws": "AK" + "IAIOSFODNN7EXAMPLE",
    "aws_secret": "q7Rk2vXw9LmZ" + "4tNb8cYh3JdF" + "6sGp1aQe5uTiVx0K",
    "jwt": ("eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            + "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0."
            + "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"),
    "pem": ("-----BEGIN " + "RSA PRIVATE KEY-----\n" + "MIIEfake0fake1fake2KEYBODY\n" * 3
            + "-----END " + "RSA PRIVATE KEY-----"),
    "slack_hook": "https://hooks.slack" + ".com/services/T01AB2CDE/B03FG4HIJ/" + "k5Lm6Np7Qr8St9Uv0Wx1Yz2A",
    "signed_url": "https://files.kakuu.example/a.csv?X-Amz-" + "Signature=" + "9f3ac17e5b2d8046" * 4,
    "slack_invite": "https://join.slack" + ".com/t/kakuu/shared_invite/" + "zt-1kakuu2ab-Q7rk2vXw9LmZ4tNb8cYh3J",
    "rpc_url": "https://mainnet.infura" + ".io/v3/" + "7c1e9a4b3d5f60828b9ad0cfe1427365",
    "eth_key": "0x" + "8e2f4a6c1b3d5e7f" + "90a1b2c3d4e5f607" + "1829304a5b6c7d8e" + "9fa0b1c2d3e4f586",
    "eth_hash": "0x" + "5c1d9e3f7a2b4860" * 4,
    "eth_dev_key": "0xac0974be" + "c39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
    "seed": "ocean " + "ladder mirror pencil jungle velvet " + "basket copper window tunnel marble rocket",
}


def expand_fixtures(text):
    for key, value in SELFTEST_FIXTURES.items():
        text = text.replace("{{" + key + "}}", value)
    return text


def selftest_dictionaries(case):
    """ケースに書かれた辞書。CSV があれば、取り込みを通して作る"""
    spec = dict(case.get("dictionary") or {})
    if case.get("csv"):
        import csv
        got = import_rows(list(csv.reader(case["csv"].splitlines())))
        spec["clients"], spec["contacts"] = got["clients"], got["contacts"]
    return [{"id": rule, "path": "", "entries": parse_dictionary("\n".join(lines))[1]}
            for rule, lines in spec.items()]


def run_selftest():
    os.environ["PII_GUARD_LANG"] = "ja"
    path = os.path.join(PLUGIN_ROOT, "tests", "cases.json")
    with open(path, "r", encoding="utf-8") as f:
        cases = json.load(f)
    failures = 0
    for case in cases:
        # 個人設定・プロジェクト設定・手元の顧客辞書に左右されないよう、組み込み設定から組み立てる。
        cfg = json.loads(json.dumps(BUILTIN_CONFIG))
        if case.get("config"):
            cfg = _merge(cfg, case["config"])
        text, dictionaries = expand_fixtures(case["text"]), selftest_dictionaries(case)
        findings = scan(text, cfg, dictionaries)
        masked = mask(text, findings)
        got = sorted(set(r for _, _, r in findings))
        expected = sorted(case["expect"])
        problem = ""
        if got != expected:
            problem = "got={}".format(",".join(got) or "(none)")
        elif case.get("masked") is not None and masked != case["masked"]:
            problem = "masked={!r}".format(masked)
        elif set(r for _, _, r in scan(masked, cfg, dictionaries)) - {"confidential"}:
            # マスク済みの本文は、貼り直せば必ず送れなければならない
            problem = "masked text is blocked again: {!r}".format(masked)
        failures += bool(problem)
        print("{}  {:<34} expected={:<28} {}".format(
            "FAIL" if problem else "PASS", case["name"], ",".join(expected) or "(none)", problem).rstrip())
    total = len(cases)
    print("\n{}/{} passed".format(total - failures, total))
    return 1 if failures else 0


def run_rules():
    cfg = load_config()
    custom = compile_custom_rules(cfg)
    dictionaries, problems = load_dictionaries(cfg)
    rules = cfg.get("rules", {})

    print("設定ファイル（下にあるものほど優先）:")
    for path in config_paths():
        mark = "✓" if os.path.isfile(path) else "-"
        print("  {} {}".format(mark, path.replace(HOME, "~")))

    print("\n組み込みルール:")
    for rid in sorted(set(LABELS) - set(DICT_RULES)):
        print("  {:<6} {:<17} {}".format(rules.get(rid, "block"), rid, label(rid)))

    print("\n顧客辞書: {}".format("" if dictionaries else "なし（README「顧客名を登録する」を参照）"))
    for d in dictionaries:  # 名前そのものは表示しない
        print("  {:<6} {:<17} {} {} 件  {}".format(rules.get(d["id"], "block"), d["id"], label(d["id"]),
                                                  len(d["entries"]), d["path"].replace(HOME, "~")))
    for problem in problems + CONFIG_PROBLEMS:
        print("  ⚠ {}".format(problem))

    print("\n独自ルール: {}".format(len(custom) or "なし"))
    for rule in custom:
        rid = rule["id"]
        extra = []
        if rule["requires"] is not None:
            extra.append("requires=" + rule["requires"].pattern)
        if rule["validate"] is not None:
            extra.append("validate")
        print("  {:<6} {:<17} {}  /{}/{}".format(
            rules.get(rid, "block"), rid, label(rid), rule["pattern"].pattern,
            ("  " + " ".join(extra)) if extra else ""))
    return 0


def run_test_rule(pattern, sample):
    """Author a rule against a sample before putting it in the config."""
    try:
        rx = re.compile(pattern)
    except re.error as exc:
        print("正規表現が不正です: {}".format(exc))
        return 1
    matches = list(rx.finditer(sample))
    if not matches:
        print("一致なし。pattern={!r}".format(pattern))
        return 1
    for m in matches:
        print("  [{}:{}] {!r}  → 表示例 {}".format(
            m.start(), m.end(), m.group(0), hint(m.group(0))))
    print("\n{} 件一致。設定に追加するには:".format(len(matches)))
    print(json.dumps({"custom_rules": [{"id": "my_rule", "label": "独自ルール",
                                        "pattern": pattern, "severity": "block"}]},
                     ensure_ascii=False, indent=2))
    return 0


def main(argv):
    # 端末の文字コード（cp932 など）に左右されないようにする。読み書きで落ちると素通しになる。
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    if "--version" in argv:
        print("pii-guard-jp " + VERSION)
        return 0
    if "--selftest" in argv:
        return run_selftest()
    if "--rules" in argv:
        return run_rules()
    if "--import-clients" in argv:
        return run_import([a for a in argv if a != "--import-clients"])
    if "--test-rule" in argv:
        i = argv.index("--test-rule")
        if len(argv) < i + 3:
            print("使い方: pii_guard.py --test-rule '<正規表現>' '<テスト文字列>'")
            return 1
        return run_test_rule(argv[i + 1], argv[i + 2])
    if "--scan" in argv:
        if len(argv) < argv.index("--scan") + 2:
            print("使い方: pii_guard.py --scan '<調べる文字列>'")
            return 1
        text = argv[argv.index("--scan") + 1]
        cfg = load_config()
        dictionaries, problems = load_dictionaries(cfg)
        findings = scan(text, cfg, dictionaries)
        problems += CONFIG_PROBLEMS + FAILED
        for start, end, rule in findings:
            print("{:<17} {}".format(rule, hint(text[start:end])))
        print("---\n" + mask(text, findings))
        if problems:
            print(incomplete_warning(problems))
        return 2 if findings else 0
    return run_hook()


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception as exc:
        # フックとして動いているときは 2 で終わる。1 だと、検査していない本文がそのまま送られることがある。
        hook = not sys.argv[1:]
        sys.stderr.write((failure_message(exc) if hook else "PII Guard internal error: {}".format(exc)) + "\n")
        sys.exit(2 if hook else 1)
