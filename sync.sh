#!/usr/bin/env bash
# KeyFabric subtree 同步脚本
# 用法:
#   ./sync.sh pull   # 从 KeyNexus / KeyScout 远程仓库拉取更新到本仓库
#   ./sync.sh push   # 把本仓库两个子目录的改动推回各自远程仓库
#
# 重要: 只选一个方向作为主开发地，不要两边同时改，否则 subtree 会冲突。
# 当前约定: KeyFabric 为主开发地，旧仓库只作发布出口（方向 B）。

set -e

ACTION="${1:-}"

pull_all() {
  echo ">>> 拉取 KeyNexus ..."
  git subtree pull --prefix=key-nexus nexus main --squash
  echo ">>> 拉取 KeyScout ..."
  git subtree pull --prefix=key-scout scout main --squash
  echo ">>> 完成"
}

push_all() {
  echo ">>> 推送 KeyNexus ..."
  git subtree push --prefix=key-nexus nexus main
  echo ">>> 推送 KeyScout ..."
  git subtree push --prefix=key-scout scout main
  echo ">>> 完成"
}

case "$ACTION" in
  pull) pull_all ;;
  push) push_all ;;
  *)
    echo "用法: ./sync.sh pull|push"
    echo "  pull - 从两个独立仓库拉取更新到 KeyFabric"
    echo "  push - 把 KeyFabric 的改动推回两个独立仓库"
    exit 1
    ;;
esac
