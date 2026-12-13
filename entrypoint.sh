#!/bin/sh
set -eu

case "${1:-node}" in
  node)
    exec uvicorn ipfs_node.app:create_app --factory --host 0.0.0.0 --port 8000
    ;;
  uploader)
    exec uvicorn uploader.app:create_app --factory --host 0.0.0.0 --port 8000
    ;;
  *)
    echo "unknown APP_MODE: $1" >&2
    exit 2
    ;;
esac
