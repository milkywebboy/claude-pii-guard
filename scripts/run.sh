#!/bin/sh
# 使える Python を探して検査を始める。Claude Code と Codex のフックは、どちらもここから始まる。
#
# 見つからないときは終了コード 2 で送信を止める。それ以外のコードで終わると、
# 「フックは失敗したが、送ってよい」と扱われ、検査していない本文がそのまま送られる。

for python in python3 python py; do
  "$python" -c 'import sys; sys.exit(sys.version_info < (3, 8))' </dev/null >/dev/null 2>&1 &&
    exec "$python" "${0%/*}/pii_guard.py" "$@"
done

case "${PII_GUARD_LANG:-ja}" in
  [Ee][Nn]*) echo "🛑 Python 3.8 or later was not found, so this prompt could not be screened and was not sent (PII Guard). Install Python and resend." ;;
  *) echo "🛑 Python 3.8 以降が見つからず検査できないため、送信を止めました（PII Guard）。Python を入れてから送り直してください" ;;
esac >&2
exit 2
