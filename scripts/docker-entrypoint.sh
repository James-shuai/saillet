#!/bin/sh
set -eu

if [ "$#" -eq 0 ]; then
  set -- serve
fi

if [ "$1" = "serve" ] && [ "${SAILLET_AUTO_INIT:-0}" = "1" ]; then
  DATA_DIR="${SAILLET_DATA_DIR:-/var/lib/saillet}"
  KEY_FILE="${SAILLET_MASTER_KEY_FILE:-$DATA_DIR/keys/master-keyring.json}"
  KEY_DIR="$(dirname "$KEY_FILE")"
  RUNNER_CA_DIR="${SAILLET_RUNNER_CA_DIR:-$DATA_DIR/keys/runner-ca}"
  AGENT_CA_DIR="${SAILLET_AGENT_CA_DIR:-$DATA_DIR/keys/agent-ca}"
  SSH_KEY="${SAILLET_GIT_SSH_HOST_KEY:-$DATA_DIR/keys/ssh_host_ed25519.pem}"
  SSH_DIR="$(dirname "$SSH_KEY")"

  mkdir -p "$DATA_DIR" "$KEY_DIR" "$SSH_DIR"
  chmod 700 "$KEY_DIR"

  saillet migrate

  if [ ! -f "$KEY_FILE" ]; then
    saillet init-master-key
  fi

  if [ ! -d "$RUNNER_CA_DIR" ] || [ -z "$(ls -A "$RUNNER_CA_DIR" 2>/dev/null)" ]; then
    saillet init-runner-ca
  fi

  if [ ! -d "$AGENT_CA_DIR" ] || [ -z "$(ls -A "$AGENT_CA_DIR" 2>/dev/null)" ]; then
    saillet init-agent-ca
  fi

  if [ ! -f "$SSH_KEY" ]; then
    saillet init-ssh-host-key
  fi

  if INIT_OUT=$(saillet init-admin 2>&1); then
    printf '%s\n' "$INIT_OUT"
  else
    case "$INIT_OUT" in
      *"already initialized"*|*"users already exist"*)
        ;;
      *)
        printf '%s\n' "$INIT_OUT" >&2
        exit 1
        ;;
    esac
  fi
fi

exec saillet "$@"
