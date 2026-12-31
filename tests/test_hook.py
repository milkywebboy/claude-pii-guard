"""フックを実際に起動して、終了コードと出力を確かめる。

    python3 -m unittest discover tests

検出の精度は cases.json（--selftest）が見る。ここで見るのは「止めるべきときに必ず止まるか」。
検出できていても、保存やクリップボードで落ちたり固まったりすれば、プロンプトは素通しになる。
"""
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "pii_guard.py")
LAUNCHER = os.path.join(ROOT, "scripts", "run.sh")
PHONE = "連絡先は 090-1234-5678 です"
# サブエージェントの報告。Claude Code 2.1.358 がフックに渡した形
REPORT = """<task-notification>
<task-id>a76579046eb2dd7b8</task-id>
<status>completed</status>
<summary>Agent "変更者を調べる" finished</summary>
<result>変更者は 高橋 恵介 様、連絡先は 090-1234-5678 です。</result>
</task-notification>"""

# 本物の xclip と同じく、標準入力を読んだあとも裏に残り、標準出力を開いたままにする
FAKE_CLIPBOARD = '#!/bin/sh\ncat > "$HOME/clipboard.txt"\n(sleep 20) &\n'


class Case(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.home, ignore_errors=True)
        self.bin = os.path.join(self.home, "bin")
        os.mkdir(self.bin)
        for name in ("pbcopy", "wl-copy", "xclip", "xsel"):
            self.write(os.path.join("bin", name), FAKE_CLIPBOARD)
            os.chmod(os.path.join(self.bin, name), 0o755)
        self.dictionaries = os.path.join(self.home, ".claude", "pii-guard", "dictionaries")

    def write(self, name, text):
        path = os.path.join(self.home, name)
        if not os.path.isdir(os.path.dirname(path)):
            os.makedirs(os.path.dirname(path))
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path

    def read(self, *name):
        with open(os.path.join(self.home, *name), encoding="utf-8") as f:
            return f.read()

    def run_script(self, args=(), stdin=b"", **env):
        full = {"HOME": self.home, "PATH": self.bin + ":/usr/bin:/bin", "LANG": "C.UTF-8"}
        full.update(env)
        p = subprocess.run([sys.executable, SCRIPT] + list(args), input=stdin, env=full, cwd=self.home,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
        return p.returncode, p.stdout.decode("utf-8"), p.stderr.decode("utf-8")


class HookTest(Case):
    def prompt(self, text, **env):
        return self.run_script(stdin=json.dumps({"prompt": text}, ensure_ascii=False).encode("utf-8"), **env)

    # --- 止める / 通す

    def test_clean_prompt_is_silent(self):
        self.assertEqual(self.prompt("このテストが落ちる理由を調べて"), (0, "", ""))

    def test_block(self):
        code, out, err = self.prompt(PHONE)
        self.assertEqual((code, out), (2, ""))  # 標準出力に JSON を書くと、Claude Code 2.1.76〜2.1.78 は止めない
        self.assertIn("電話番号", err)
        self.assertNotIn("1234-5678", err)
        self.assertEqual(self.read("clipboard.txt"), "連絡先は [電話番号を削除] です")
        saved = os.path.join(self.home, ".claude", "pii-guard", "blocked")
        path = os.path.join(saved, os.listdir(saved)[0])
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_bypass_marker(self):
        self.assertEqual(self.prompt(PHONE + " #pii-ok")[0], 0)

    def test_warn_passes_with_a_note(self):
        self.write(".claude/pii-guard.config.json", '{"rules": {"phone": "warn"}}')
        code, out, _ = self.prompt(PHONE)
        self.assertEqual(code, 0)
        self.assertIn("電話番号", json.loads(out)["hookSpecificOutput"]["additionalContext"])

    def test_pasted_wrapper_is_not_copied(self):
        self.prompt('\n<pasted_content id="1a2b">\n' + PHONE + '\n</pasted_content id="1a2b">')
        self.assertEqual(self.read("clipboard.txt"), "連絡先は [電話番号を削除] です")

    # --- 自動で届く報告は止めない。利用者が打った文は、報告と一緒でも止める

    def test_background_report_passes(self):
        self.assertEqual(self.prompt(REPORT), (0, "", ""))
        self.assertEqual(self.prompt(REPORT + "\n" + REPORT + "\n"), (0, "", ""))

    def test_text_typed_after_a_report_is_screened(self):
        self.assertEqual(self.prompt(REPORT + "\n" + PHONE)[0], 2)
        self.assertEqual(self.read("clipboard.txt"), "連絡先は [電話番号を削除] です")

    def test_pasted_report_is_screened(self):
        self.assertEqual(self.prompt("この報告を要約して\n" + REPORT)[0], 2)

    # --- 途中で何が起きても、止めるべきものは止める

    def test_error_while_screening_blocks(self):
        self.write("broken/sitecustomize.py", "import json\ndel json.loads\n")  # 必ず途中で例外が起きる Python
        code, _, err = self.prompt(PHONE, PYTHONPATH=os.path.join(self.home, "broken"))
        self.assertEqual(code, 2)
        self.assertIn("検査中にエラーが起きたため、送信を止めました", err)
        self.assertIn("/plugin", err)

    def test_clipboard_tool_staying_alive_does_not_hang(self):
        started = time.time()
        self.assertEqual(self.prompt(PHONE)[0], 2)
        self.assertLess(time.time() - started, 8)

    def test_broken_emoji(self):
        code, _, _ = self.run_script(stdin=b'{"prompt": "\\ud83d 090-1234-5678"}')
        self.assertEqual(code, 2)

    def test_terminal_encoding(self):
        for encoding in ("cp932", "ascii"):
            self.assertEqual(self.prompt(PHONE, PYTHONIOENCODING=encoding)[0], 2, encoding)

    def test_unwritable_home(self):
        self.assertEqual(self.prompt(PHONE, HOME=os.devnull)[0], 2)

    # --- 設定を書き間違えても、黙って守りが外れない

    def test_broken_config(self):
        self.write(".claude/pii-guard.config.json", '{"rules": {"phone": "off" // comment\n}}')
        self.assertEqual(self.prompt(PHONE)[0], 2)
        self.assertIn("pii-guard.config.json", json.loads(self.prompt("こんにちは")[1])["systemMessage"])

    def test_unknown_severity_blocks(self):
        self.write(".claude/pii-guard.config.json", '{"rules": {"phone": "blok"}}')
        self.assertEqual(self.prompt(PHONE)[0], 2)
        self.assertIn("rules.phone", json.loads(self.prompt("こんにちは")[1])["systemMessage"])

    def test_allow_pattern_written_as_a_string(self):
        # 1 文字ずつの正規表現として扱うと、数字を含むものが何でも許可されてしまう
        self.write(".claude/pii-guard.config.json", '{"allow_patterns": "^03-1234-0000$"}')
        self.assertEqual(self.prompt(PHONE)[0], 2)
        self.assertEqual(self.prompt("代表番号は 03-1234-0000 です")[0], 0)

    def test_malformed_values_do_not_disable_the_guard(self):
        for config in ('{"rules": ["phone"]}', '{"custom_rules": [{"id": "x", "pattern": 5}]}',
                       '{"allow_patterns": [""]}', "[]"):
            self.write(".claude/pii-guard.config.json", config)
            self.assertEqual(self.prompt(PHONE)[0], 2, config)

    def test_unusable_custom_rule_is_reported(self):
        self.write(".claude/pii-guard.config.json", '{"custom_rules": [{"pattern": "EMP-[0-9]{6}"}]}')
        self.assertIn("EMP-", json.loads(self.prompt("こんにちは")[1])["systemMessage"])

    def test_missing_dictionary_is_reported(self):
        self.write(".claude/pii-guard.config.json", '{"dictionaries": ["~/nowhere/clients.txt"]}')
        code, out, _ = self.prompt("このテストが落ちる理由を調べて")
        self.assertEqual(code, 0)
        self.assertIn("nowhere", json.loads(out)["systemMessage"])

    @unittest.skipIf(not hasattr(os, "geteuid") or os.geteuid() == 0, "root は権限のないフォルダーも開ける")
    def test_unreadable_dictionary_folder_does_not_stop_other_checks(self):
        os.makedirs(self.dictionaries)
        os.chmod(self.dictionaries, 0)
        self.addCleanup(os.chmod, self.dictionaries, 0o700)
        self.assertEqual(self.prompt(PHONE)[0], 2)
        self.assertIn("dictionaries", json.loads(self.prompt("こんにちは")[1])["systemMessage"])

    # --- 顧客辞書

    def test_import_then_block(self):
        source = self.write("clients.csv", "会社名,担当者名\n株式会社架空商事,高橋 恵介\nカクウペイ株式会社,中村 美咲\n")
        code, out, _ = self.run_script(["--import-clients", source])
        self.assertEqual(code, 0)
        for name in ("架空商事", "カクウペイ", "高橋", "中村"):
            self.assertNotIn(name, out)  # 画面に顧客名を出さない
        for name in ("clients.txt", "contacts.txt"):
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.dictionaries, name)).st_mode), 0o600)

        code, _, err = self.prompt("架空商事の件、カクウペイとの違いを教えて")
        self.assertEqual(code, 2)
        self.assertIn("顧客名: 2件", err)

    def test_reimport_keeps_manual_edits(self):
        source = self.write("clients.csv", "会社名\n株式会社架空商事\nカクウペイ株式会社\n")
        self.run_script(["--import-clients", source])
        path = os.path.join(self.dictionaries, "clients.txt")
        edited = "\n".join("# " + line if line.startswith("カクウペイ") else line
                           for line in self.read(path).split("\n"))
        self.write(path, edited)
        self.run_script(["--import-clients", source])
        self.assertEqual(self.read(path), edited)
        self.assertEqual(self.prompt("カクウペイの件")[0], 0)

    def test_import_without_company_column(self):
        source = self.write("tasks.csv", "タスク,期限\n請求書,4/1\n")
        code, out, err = self.run_script(["--import-clients", source])
        self.assertEqual(code, 1)
        self.assertIn("タスク", out + err)
        self.assertFalse(os.path.exists(os.path.join(self.dictionaries, "clients.txt")))


class CodexTest(HookTest):
    """上のすべてを Codex の呼び出し方でも確かめる。turn_id が付き、CLAUDE_PROJECT_DIR は付かない"""

    def prompt(self, text, cwd=None, **env):
        payload = {"hook_event_name": "UserPromptSubmit", "turn_id": "t1", "cwd": cwd or self.home, "prompt": text}
        return self.run_script(stdin=json.dumps(payload, ensure_ascii=False).encode("utf-8"), **env)

    def test_message_names_codex(self):
        _, _, err = self.prompt(PHONE)
        self.assertIn("Codex への送信を止めました", err)
        self.assertNotIn("Claude への", err)
        self.assertNotIn("入力欄に残った", err)  # Codex は止めたあとに入力欄を空にする

    def test_repository_settings_from_a_subfolder(self):
        self.write("repo/.claude/pii-guard.json", '{"rules": {"phone": "off"}}')
        self.write("repo/.git/HEAD", "")
        self.write("repo/src/a.py", "")
        self.assertEqual(self.prompt(PHONE, cwd=os.path.join(self.home, "repo", "src"))[0], 0)
        self.assertEqual(self.prompt(PHONE)[0], 2)

    def company_copy(self, folder, version, client):
        """組織で配っている形のプラグイン（設定と辞書を同梱）"""
        root = os.path.join(folder, "company-guard")
        self.write(os.path.join(root, ".claude-plugin", "plugin.json"),
                   json.dumps({"name": "company-guard", "version": version}))
        self.write(os.path.join(root, "config.default.json"), '{"dictionaries": ["dictionaries"]}')
        self.write(os.path.join(root, "dictionaries", "clients.txt"), client)
        return os.path.join(self.home, root)

    def test_newer_company_copy_from_claude_is_used(self):
        mine = self.company_copy("codex", "0.4.9", "ヒバリ証券")
        synced = os.path.join(".claude", "plugins", "synced", "org_user")
        self.company_copy(synced, "0.4.10", "ヒバリ証券\nモグラ印刷")
        self.assertEqual(self.prompt("モグラ印刷の件", CLAUDE_PLUGIN_ROOT=mine)[0], 2)
        self.company_copy(synced, "0.4.8", "カクウペイ")  # 古いほうは使わない
        self.assertEqual(self.prompt("カクウペイの件", CLAUDE_PLUGIN_ROOT=mine)[0], 0)
        self.assertEqual(self.prompt("ヒバリ証券の件", CLAUDE_PLUGIN_ROOT=mine)[0], 2)


class LauncherTest(Case):
    """hooks.json が起動する run.sh。検査を始められないときも、送信は必ず止める"""

    def launch(self, python):
        shutil.rmtree(self.bin)
        os.mkdir(self.bin)
        for name, body in python.items():
            self.write(os.path.join("bin", name), "#!/bin/sh\n" + body)
            os.chmod(os.path.join(self.bin, name), 0o755)
        p = subprocess.run(["/bin/sh", LAUNCHER], input=json.dumps({"prompt": PHONE}).encode("utf-8"),
                           env={"HOME": self.home, "PATH": self.bin, "LANG": "C.UTF-8"},
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
        return p.returncode, p.stderr.decode("utf-8")

    def test_finds_a_usable_python(self):
        code, err = self.launch({"python3": "exit 1\n", "python": 'exec "{}" "$@"\n'.format(sys.executable)})
        self.assertEqual(code, 2)
        self.assertIn("電話番号", err)

    def test_no_python_blocks(self):
        code, err = self.launch({})
        self.assertEqual(code, 2)
        self.assertIn("Python 3.8 以降が見つからず", err)


POWERSHELL = shutil.which("powershell") or shutil.which("pwsh")


@unittest.skipUnless(POWERSHELL, "PowerShell がない")
class WindowsTest(unittest.TestCase):
    """Windows の Codex は、フックの commandWindows を powershell.exe -NoProfile -Command で起動する"""

    def setUp(self):
        self.home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.home, ignore_errors=True)

    def launch(self, text, **env):
        with open(os.path.join(ROOT, "hooks", "codex.json"), encoding="utf-8") as f:
            command = json.load(f)["hooks"]["UserPromptSubmit"][0]["hooks"][0]["commandWindows"]
        payload = {"hook_event_name": "UserPromptSubmit", "turn_id": "t1", "cwd": self.home, "prompt": text}
        p = subprocess.run([POWERSHELL, "-NoProfile", "-Command", command],
                           input=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                           env=dict(os.environ, HOME=self.home, USERPROFILE=self.home, PLUGIN_ROOT=ROOT, **env),
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        return p.returncode, p.stdout.decode("utf-8"), p.stderr.decode("utf-8")

    def test_blocks_and_explains_in_japanese(self):
        code, _, err = self.launch(PHONE + "😀")  # Windows の既定の文字コードでは書けない文字
        self.assertEqual(code, 2, err)
        self.assertTrue(err.startswith("🛑 個人情報・機密情報の可能性があるため、Codex への送信を止めました"), err)
        self.assertIn("元の本文の退避先", err)

    def test_passes_an_ordinary_prompt(self):
        code, out, err = self.launch("この関数を短くして")
        self.assertEqual((code, out), (0, ""), err)

    def test_warning_stays_readable(self):
        os.mkdir(os.path.join(self.home, ".claude"))
        with open(os.path.join(self.home, ".claude", "pii-guard.config.json"), "w") as f:
            f.write('{"rules": {"phone": "warn"}}')
        code, out, err = self.launch(PHONE)
        self.assertEqual(code, 0, err)
        self.assertIn("電話番号", json.loads(out)["systemMessage"])

    def test_no_python_blocks(self):
        code, _, err = self.launch(PHONE, PATH=self.home)
        self.assertEqual(code, 2, err)
        self.assertIn("Python 3.8 or later was not found", err)

    @unittest.skipUnless(os.name == "nt", "Windows のクリップボードがない")
    def test_masked_copy_is_not_garbled(self):
        self.launch(PHONE)
        script = "[Console]::OutputEncoding = [Text.Encoding]::UTF8; Get-Clipboard"
        shown = subprocess.run([POWERSHELL, "-NoProfile", "-Command", script], stdout=subprocess.PIPE, timeout=60)
        self.assertEqual(shown.stdout.decode("utf-8").strip(), "連絡先は [電話番号を削除] です")


class PackageTest(unittest.TestCase):
    def load(self, *path):
        with open(os.path.join(ROOT, *path), encoding="utf-8") as f:
            return json.load(f)

    def test_versions_match(self):
        # 版番号が変わらないと、更新しても利用者に届かない
        claude, codex = self.load(".claude-plugin", "plugin.json"), self.load(".codex-plugin", "plugin.json")
        shown = subprocess.run([sys.executable, SCRIPT, "--version"], stdout=subprocess.PIPE).stdout.decode().split()[-1]
        listed = self.load(".claude-plugin", "marketplace.json")["plugins"]
        self.assertEqual({claude["version"], codex["version"]} | {p["version"] for p in listed}, {shown})
        self.assertEqual(claude["name"], codex["name"])
        # 以前の名前の項目を消すと、その名前で入れた人の検査が、更新したあと黙って止まる
        self.assertEqual([p["name"] for p in listed], [claude["name"], "pii-guard"])

    def test_readme_uses_the_real_names(self):
        # 退避先のパスには、プラグインと配布元の名前が入る。README とずれると、止めた本文を AI から隠せない
        market = self.load(".claude-plugin", "marketplace.json")["name"]
        plugin = self.load(".claude-plugin", "plugin.json")
        repository = plugin["repository"].replace("https://github.com/", "")
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
            readme = f.read()
        wanted = [text.format(plugin["name"], market, repository) for text in (
            "claude plugin marketplace add {2}\n", "codex plugin marketplace add {2}\n",
            "claude plugin install {0}@{1}\n", "claude plugin update {0}@{1}\n", "codex plugin add {0}@{1}\n",
            "~/.claude/plugins/marketplaces/{1}/", "~/.codex/plugins/cache/{1}/{0}/",
            "~/.claude/plugins/data/{0}-{1}/", "~/.codex/plugins/data/{0}-{1}\"")]
        self.assertEqual([text for text in wanted if text not in readme], [])
        self.assertNotRegex(market, "^(claude|anthropic|codex|openai)-")   # 公式のものと紛らわしい名前にしない

    def test_hooks_stop_when_screening_cannot_run(self):
        for path, variable in (("hooks.json", "CLAUDE_PLUGIN_ROOT"), ("codex.json", "PLUGIN_ROOT")):
            hook = self.load("hooks", path)["hooks"]["UserPromptSubmit"][0]["hooks"][0]
            self.assertEqual(hook["command"], 'sh "${%s}/scripts/run.sh"' % variable)
            self.assertEqual(hook["onFailure"], "block")  # 時間切れや起動の失敗でも止める
        self.assertEqual(self.load(".codex-plugin", "plugin.json")["hooks"], "./hooks/codex.json")


if __name__ == "__main__":
    unittest.main()
