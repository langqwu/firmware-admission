#!/usr/bin/env bash
# 回放 planner 生成的 commands.txt（不需要 pyyaml / pytest）。
# 用法：
#   bash materials/shadownet/replay_plan.sh <commands.txt> [post_capture_wait_s]
# 环境变量：
#   PRE_TEARDOWN_CMD  采集等待结束后、停后台进程之前执行的检查命令（可选）
# 规则：# 行是注释；以 " &" 结尾的行进后台；遇到 `# teardown (LIFO)` 时
#       等待采集 → 跑 hook → 停后台进程 → 按文件顺序执行 teardown。
set -u

PLAN="${1:?usage: replay_plan.sh <commands.txt> [wait_s]}"
WAIT_S="${2:-8}"
export PLAN

[[ -r "$PLAN" ]] || { echo "读不到计划文件: $PLAN"; exit 2; }

pids=()
rc_bad=0
skip_run=0

stop_bg() {
  for ((i = ${#pids[@]} - 1; i >= 0; i--)); do
    kill -INT "${pids[$i]}" 2>/dev/null || true
  done
  sleep 1
  for pid in "${pids[@]}"; do
    kill -9 "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  pids=()
}

trap 'echo "[trap] 中断，开始清理"; stop_bg' INT TERM

phase=run
while IFS= read -r line || [[ -n "$line" ]]; do
  line="${line%$'\r'}"
  [[ -z "${line// /}" ]] && continue
  [[ "$line" == "#"* && "$line" != "# teardown (LIFO)"* ]] && continue

  if [[ "$line" == "# teardown (LIFO)"* ]]; then
    echo "[phase] 采集 ${WAIT_S}s 后执行 teardown"
    sleep "$WAIT_S"
    if [[ -n "${PRE_TEARDOWN_CMD:-}" ]]; then
      echo "[hook] 执行收尾前检查"
      bash -c "$PRE_TEARDOWN_CMD"
      echo "[hook] rc=$?"
    fi
    stop_bg
    phase=teardown
    continue
  fi

  if [[ "$phase" == run ]]; then
    [[ "$skip_run" == 1 ]] && continue
    if [[ "$line" == *" &" ]]; then
      eval "${line% &}" &
      pids+=("$!")
      echo "[bg ] $line"
      continue
    fi
  fi

  echo "[fg ] $line"
  timeout 25 bash -c "$line"
  rc=$?
  if [[ $rc -ne 0 ]]; then
    echo "[err] rc=$rc :: $line"
    if [[ "$phase" == run ]]; then
      rc_bad=$rc
      skip_run=1
    fi
  fi
done < "$PLAN"

[[ "$phase" == run ]] && stop_bg
exit "$rc_bad"
