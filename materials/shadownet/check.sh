#!/usr/bin/env bash
# 提交前门禁：单测 + lint（ruff F/E9）。Windows 或 WSL 均可，无需 root。
# 用法：bash materials/shadownet/check.sh
# 退码：0 全通过；1 任一检查失败；2 环境不可用（找不到 python）
set -u

SELF_DIR=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$SELF_DIR/../.." && pwd)
cd "$REPO" || exit 2

# Windows 的 Git Bash 里 python3 可能是应用商店占位符（存在但跑不了），必须试跑一次
PY=""
for cand in python python3; do
  if command -v "$cand" >/dev/null 2>&1 && "$cand" -c 'import sys' >/dev/null 2>&1; then
    PY=$cand
    break
  fi
done
[[ -n "$PY" ]] || { echo "找不到可用的 python"; exit 2; }
RC=0

echo "## pytest"
"$PY" -m pytest -q || RC=1

echo
echo "## ruff（F = 未用导入/变量、重复定义；E9 = 语法错误）"
if "$PY" -m ruff --version >/dev/null 2>&1; then
  "$PY" -m ruff check --config configs/ruff.toml src tests || RC=1
elif command -v ruff >/dev/null 2>&1; then
  ruff check --config configs/ruff.toml src tests || RC=1
else
  echo "跳过：未安装 ruff（pip install ruff 或 pip install -i https://pypi.tuna.tsinghua.edu.cn/simple ruff）"
  echo "注意：本次只跑了 pytest，lint 未执行"
fi

exit "$RC"
