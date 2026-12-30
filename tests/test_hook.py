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
PHONE = "連絡先は 090-1234-5678 です"

# 本物の xclip と同じく、標準入力を読んだあとも裏に残り、標準出力を開いたままにする
FAKE_CLIPBOARD = '#!/bin/sh\ncat > "$HOME/clipboard.txt"\n(sleep 20) &\n'


class HookTest(unittest.TestCase):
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

    def prompt(self, text, **env):
        return self.run_script(stdin=json.dumps({"prompt": text}, ensure_ascii=False).encode("utf-8"), **env)

    # --- 止める / 通す

    def test_clean_prompt_is_silent(self):
        self.assertEqual(self.prompt("このテストが落ちる理由を調べて"), (0, "", ""))

    def test_block(self):
        code, _, err = self.prompt(PHONE)
        self.assertEqual(code, 2)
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

    # --- 途中で何が起きても、止めるべきものは止める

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


if __name__ == "__main__":
    unittest.main()
