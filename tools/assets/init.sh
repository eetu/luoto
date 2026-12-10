#!/bin/sh
# Entrypoint of every dev container: root, from the read-only tools volume, in root's own
# environment (`sandbox root`), never the image's. Makes an arbitrary image usable behind the
# gate: CA trust, resolver, user + sudo, proxy config for tools that ignore the environment,
# git over HTTPS, agent briefing. Each step is best-effort so unusual images still start;
# `sandbox selftest` verifies the result.
set -u

T=/opt/umpio
CA="$T/env/ca.crt"
BUNDLE=/etc/umpio/ca-bundle.pem
USER_UID="${UMPIO_UID:-1000}"
USER_NAME="${UMPIO_USER:-dev}"
PROXY="${HTTPS_PROXY:-http://gate:3128}"

log() { echo "umpio-init: $*" >&2; }
have() { command -v "$1" >/dev/null 2>&1; }
# passwd field N of the user with USER_UID (busybox images have no getent)
pw() { awk -F: -v u="$USER_UID" -v f="$1" '$3==u{print $f; exit}' /etc/passwd 2>/dev/null; }

mkdir -p /etc/umpio

# --- tun link: an env without a network card reaches the gate over a socket the host joins --
if [ "${UMPIO_NET:-}" = tun ]; then
  UMPIO_GATE_IP="${UMPIO_GATE_IP:-169.254.1.1}"
  NET_SOCK="${UMPIO_NET_SOCKET:-/run/umpio-net/net.sock}"
  rm -f "$NET_SOCK"
  mkdir -p /run/umpio
  "$T/bin/sandbox" net --socket "$NET_SOCK" </dev/null >/run/umpio/net.log 2>&1 &
  i=0
  while [ ! -S "$NET_SOCK" ] && [ "$i" -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
  if [ ! -S "$NET_SOCK" ]; then
    log "warning: the tun link did not start; this env has no network"
    head -c 4096 /run/umpio/net.log >&2
  fi
fi

# --- resolver: the gate is the only DNS server -------------------------------------------
if [ -n "${UMPIO_GATE_IP:-}" ]; then
  if ! grep -q "nameserver ${UMPIO_GATE_IP}\$" /etc/resolv.conf 2>/dev/null; then
    printf 'nameserver %s\noptions ndots:0\n' "$UMPIO_GATE_IP" >/etc/resolv.conf 2>/dev/null ||
      log "warning: /etc/resolv.conf is read-only and does not point at the gate"
  fi
  grep -q "[[:space:]]gate\$" /etc/hosts 2>/dev/null ||
    printf '%s gate\n' "$UMPIO_GATE_IP" >>/etc/hosts 2>/dev/null || true
fi

# --- CA: system store + one combined bundle every tool points at -------------------------
# The env's CA, then the CAs its config trusts ($T/env/cas, one file each), for what reaches
# the env unread (a tunnel). Those an earlier start installed go first.
if [ -f "$CA" ]; then
  if [ -d /usr/local/share/ca-certificates ] && have update-ca-certificates; then
    rm -f /usr/local/share/ca-certificates/umpio-trusted-*.crt
    for c in "$T"/env/cas/*.crt; do
      [ -f "$c" ] && cp "$c" "/usr/local/share/ca-certificates/umpio-trusted-${c##*/}"
    done
    cp "$CA" /usr/local/share/ca-certificates/umpio-env.crt && update-ca-certificates >/dev/null 2>&1
  elif [ -d /etc/pki/ca-trust/source/anchors ] && have update-ca-trust; then
    rm -f /etc/pki/ca-trust/source/anchors/umpio-trusted-*.crt
    for c in "$T"/env/cas/*.crt; do
      [ -f "$c" ] && cp "$c" "/etc/pki/ca-trust/source/anchors/umpio-trusted-${c##*/}"
    done
    cp "$CA" /etc/pki/ca-trust/source/anchors/umpio-env.crt && update-ca-trust extract >/dev/null 2>&1
  fi
  SYSTEM=""
  for f in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/cert.pem; do
    [ -s "$f" ] && SYSTEM="$f" && break
  done
  if [ -n "$SYSTEM" ] && grep -q "$(sed -n 2p "$CA")" "$SYSTEM" 2>/dev/null; then
    cp "$SYSTEM" "$BUNDLE"
  else
    # No system store (or it could not be updated): Mozilla roots from the tools image, the env
    # CA and the CAs it trusts.
    {
      cat "${SYSTEM:-$T/ca-bundle.base.pem}" 2>/dev/null || cat "$T/ca-bundle.base.pem"
      cat "$CA"
      for c in "$T"/env/cas/*.crt; do [ -f "$c" ] && cat "$c"; done
    } >"$BUNDLE"
  fi
  chmod 644 "$BUNDLE"
else
  log "warning: no env CA at $CA; HTTPS through the gate will fail"
fi

# --- user: uid 1000, with passwordless sudo unless `sudo = false` -------------------------
EXISTING="$(pw 1)"
if [ -n "$EXISTING" ]; then
  USER_NAME="$EXISTING"
else
  SHELL_BIN=/bin/sh
  [ -x /bin/bash ] && SHELL_BIN=/bin/bash
  if have useradd; then
    useradd -u "$USER_UID" -U -m -d "/home/$USER_NAME" -s "$SHELL_BIN" "$USER_NAME" 2>/dev/null ||
      useradd -u "$USER_UID" -m -d "/home/$USER_NAME" -s "$SHELL_BIN" "$USER_NAME"
  elif have adduser; then
    adduser -D -u "$USER_UID" -h "/home/$USER_NAME" -s "$SHELL_BIN" "$USER_NAME"
  else
    log "warning: cannot create user $USER_NAME"
  fi
fi
HOME_DIR="$(pw 6)"
HOME_DIR="${HOME_DIR:-/home/$USER_NAME}"
mkdir -p "$HOME_DIR"
# A new volume on a runtime that formats it (Apple's) is root's and holds an empty lost+found.
for d in /workspace "$HOME_DIR" /shares; do
  [ "$(ls -A "$d" 2>/dev/null)" = "lost+found" ] && rmdir "$d/lost+found" 2>/dev/null
done
[ "$(stat -c %u "$HOME_DIR" 2>/dev/null)" = "$USER_UID" ] || chown "$USER_UID:$USER_UID" "$HOME_DIR"
# zsh runs its new-user wizard in a home without zsh files; the image's defaults are enough.
# Written as the user: root would follow a link the user left in its home.
if have zsh; then
  su -s /bin/sh "$USER_NAME" -c "cd \"$HOME_DIR\" || exit 0
    for f in .zshenv .zprofile .zshrc .zlogin; do { [ -e \$f ] || [ -L \$f ]; } && exit 0; done
    echo '# Your zsh config. Defaults: /etc/zsh/zshrc' >.zshrc" 2>/dev/null || true
fi
for d in /workspace /shares; do
  if [ -d "$d" ] && [ "$(stat -c %u "$d" 2>/dev/null)" = "0" ] && [ -z "$(ls -A "$d" 2>/dev/null)" ]; then
    chown "$USER_UID:$USER_UID" "$d"
  fi
done
# The proxy and CA variables the gate sets: kept through sudo, written to the profile.
VARS="HTTP_PROXY HTTPS_PROXY NO_PROXY http_proxy https_proxy no_proxy SSL_CERT_FILE NODE_EXTRA_CA_CERTS REQUESTS_CA_BUNDLE CURL_CA_BUNDLE PIP_CERT CARGO_HTTP_CAINFO GIT_SSL_CAINFO DENO_CERT GRPC_DEFAULT_SSL_ROOTS_FILE_PATH NODE_USE_ENV_PROXY UMPIO_ENV"
if [ "${UMPIO_SUDO:-}" = off ]; then
  # The container runs with no_new_privs, so no sudo rule (the image's own included) or
  # setuid program leads to root; this `sudo`, first on the PATH, says what does instead.
  rm -f /etc/sudoers.d/umpio
  mkdir -p /usr/local/bin /run/umpio
  cat >/usr/local/bin/sudo <<'EOF'
#!/bin/sh
echo "sudo is off in this env: ask for a system package with" >&2
echo "  sandbox request --package <name> --reason \"<why>\"" >&2
exit 1
EOF
  chmod 755 /usr/local/bin/sudo
  echo off >/run/umpio/sudo
elif [ -d /etc/sudoers.d ] || have sudo; then
  mkdir -p /etc/sudoers.d
  cat >/etc/sudoers.d/umpio <<EOF
$USER_NAME ALL=(ALL) NOPASSWD:ALL
Defaults env_keep += "$VARS"
EOF
  chmod 440 /etc/sudoers.d/umpio
fi

# --- proxy for tools that read files instead of the environment ---------------------------
if [ -d /etc/apt/apt.conf.d ]; then
  printf 'Acquire::http::Proxy "%s";\nAcquire::https::Proxy "%s";\n' "$PROXY" "$PROXY" \
    >/etc/apt/apt.conf.d/99umpio-proxy
fi
: >/etc/profile.d/umpio.sh 2>/dev/null && {
  for v in $VARS; do
    eval "val=\${$v:-}"
    [ -n "$val" ] && printf 'export %s=%s\n' "$v" "$val" >>/etc/profile.d/umpio.sh
  done
  [ -f /etc/environment ] && grep -q UMPIO_ENV /etc/environment ||
    sed 's/^export //' /etc/profile.d/umpio.sh >>/etc/environment
  echo '. /etc/umpio-shell.sh' >>/etc/profile.d/umpio.sh
}
# Every shell, login or not: editors' SSH terminals start non-login shells that miss both the
# container's PATH and profile.d. User-level installs (agents, `npm i -g`, pipx) go on PATH;
# the per-run env (agent settings, placeholders, sandbox secrets) lives in memory only.
# An open interactive shell takes what the host writes later (`umpio var`, an approved request)
# at its next prompt: vars.sum against the UMPIO_ENV_SUM of its last load, and the names that
# load exported (UMPIO_ENV_NAMES) but this one doesn't are unset.
cat >/etc/umpio-shell.sh <<'EOF'
case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) PATH="$HOME/.local/bin:$PATH"; export PATH ;; esac
[ -r /run/umpio/env.sh ] && . /run/umpio/env.sh
__umpio_env() {
  __umpio_rc=$?
  if [ -r /run/umpio/vars.sum ] && IFS= read -r __umpio_sum </run/umpio/vars.sum &&
    [ "$__umpio_sum" != "${UMPIO_ENV_SUM:-}" ]; then
    __umpio_old=${UMPIO_ENV_NAMES:-}
    . /run/umpio/env.sh
    eval "set -- $__umpio_old"
    for __umpio_n; do
      case " $UMPIO_ENV_NAMES " in *" $__umpio_n "*) ;; *) unset "$__umpio_n" ;; esac
    done
    # A file read half-written lacks its last line, the fingerprint: read again next prompt.
    if [ "${UMPIO_ENV_SUM:-}" = "$__umpio_sum" ]; then
      echo "umpio: this shell has the env's variables as changed now" >&2
    fi
  fi
  unset __umpio_sum __umpio_old __umpio_n
  # The prompt and its other hooks see the last command's status, not this one's.
  return $__umpio_rc
}
case $- in *i*)
  if [ -n "${ZSH_VERSION:-}" ]; then
    autoload -Uz add-zsh-hook && add-zsh-hook precmd __umpio_env
  elif [ -n "${BASH_VERSION:-}" ]; then
    case ";${PROMPT_COMMAND:-};" in
      *";__umpio_env;"*) ;;
      *) PROMPT_COMMAND="__umpio_env${PROMPT_COMMAND:+;$PROMPT_COMMAND}" ;;
    esac
  fi
  ;;
esac
EOF
for rc in /etc/bash.bashrc /etc/bashrc /etc/zsh/zshenv /etc/zshenv; do
  [ -f "$rc" ] && ! grep -q /etc/umpio-shell.sh "$rc" && echo '. /etc/umpio-shell.sh' >>"$rc"
done
if [ -d /etc/fish ]; then
  mkdir -p /etc/fish/conf.d
  cat >/etc/fish/conf.d/umpio.fish <<'EOF'
contains -- $HOME/.local/bin $PATH; or set -gx PATH $HOME/.local/bin $PATH
test -r /run/umpio/env.fish; and source /run/umpio/env.fish
if status is-interactive
    function __umpio_env --on-event fish_prompt
        test -r /run/umpio/vars.sum; or return
        read -l sum </run/umpio/vars.sum
        test "$sum" = "$UMPIO_ENV_SUM"; and return
        set -l old $UMPIO_ENV_NAMES
        source /run/umpio/env.fish
        for n in $old
            contains -- $n $UMPIO_ENV_NAMES; or set -e $n
        end
        test "$UMPIO_ENV_SUM" = "$sum"
        and echo "umpio: this shell has the env's variables as changed now" >&2
    end
end
EOF
fi

# --- git: remote rewrites, written by the host at `up` ---------------------------------------
# SSH remotes go to HTTPS unless `[credentials.ssh]` covers their host; Azure DevOps aliases
# and legacy URLs to dev.azure.com. A missing include is ignored until `up` writes it.
if have git; then
  git config --system http.sslCAInfo "$BUNDLE"
  git config --system safe.directory /workspace
  git config --system include.path /run/umpio/gitconfig
  # A repo under /shares, or in a mounted /workspace, is also this machine's, whose index
  # numbers owners and inodes its own way: git there judges a file by its size and time.
  printf '[core]\n\tcheckStat = minimal\n\ttrustctime = false\n' >/etc/gitconfig-umpio-shares
  git config --system includeIf.gitdir:/shares/.path /etc/gitconfig-umpio-shares
  if [ "${UMPIO_WORKSPACE:-}" = mount ]; then
    git config --system includeIf.gitdir:/workspace/.path /etc/gitconfig-umpio-shares
  fi
fi

# --- ssh: logins signed by the vault's agent, to pinned host keys only ---------------------
if [ -d /etc/ssh ]; then
  mkdir -p /etc/ssh/ssh_config.d /run/umpio/ssh
  chown "$USER_UID" /run/umpio/ssh 2>/dev/null || true
  chmod 700 /run/umpio/ssh
  cat >/etc/ssh/ssh_config.d/umpio.conf <<'EOF'
# Written by umpio: the key stays in the vault, and only pinned host keys are trusted.
Host *
  IdentityAgent /run/umpio/ssh/agent.sock
  GlobalKnownHostsFile /run/umpio/ssh_known_hosts
  UserKnownHostsFile /dev/null
  StrictHostKeyChecking yes
  ForwardAgent no
EOF
  su -s /bin/sh "$USER_NAME" -c "$T/bin/sandbox ssh-agent >/dev/null 2>&1 &" 2>/dev/null || true
fi

# --- helper and agent briefing ------------------------------------------------------------
ln -sf "$T/bin/sandbox" /usr/local/bin/sandbox 2>/dev/null || true
mkdir -p /etc/claude-code
[ -e /etc/claude-code/CLAUDE.md ] || ln -s "$T/AGENTS.md" /etc/claude-code/CLAUDE.md

# --- Chromium/NSS trust (VS Code webviews, Electron tools) --------------------------------
# The db is in the home volume, which outlives renewed CAs: the ones it holds go first.
if have certutil && [ -f "$CA" ]; then
  su -s /bin/sh "$USER_NAME" -c "mkdir -p \"$HOME_DIR/.pki/nssdb\" &&
    (certutil -d sql:$HOME_DIR/.pki/nssdb -L >/dev/null 2>&1 || certutil -d sql:$HOME_DIR/.pki/nssdb -N --empty-password) &&
    for i in 1 2 3; do certutil -d sql:$HOME_DIR/.pki/nssdb -D -n umpio-env 2>/dev/null || break; done &&
    certutil -d sql:$HOME_DIR/.pki/nssdb -A -t C,, -n umpio-env -i $CA" >/dev/null 2>&1 || true
  # luoto -> umpio: the CA as luoto named it.
  su -s /bin/sh "$USER_NAME" -c "certutil -d sql:$HOME_DIR/.pki/nssdb -D -n luoto-env" >/dev/null 2>&1 || true
fi

# --- sshd host keys for SSH-capable editors (umpio ssh-proxy runs `sshd -i`) --------------
if have ssh-keygen && [ -d /etc/ssh ]; then
  ssh-keygen -A >/dev/null 2>&1 || true
  mkdir -p /run/sshd
fi

mkdir -p /run/umpio
echo "$USER_NAME" >/run/umpio/user
touch /run/umpio/ready
log "ready (user $USER_NAME, env ${UMPIO_ENV:-?})"
# A runtime that keeps the container's output uncapped (Apple's) gets nothing more: no process
# keeps it open, so root in the sandbox can't write to it through /proc either. Its /dev is the
# VM's, whose consoles the runtime logs uncapped on the host: their nodes go, and the container
# lacks MKNOD to make them again.
if [ "${UMPIO_OUTPUT:-}" = startup ]; then
  rm -f /dev/console /dev/kmsg /dev/hvc[0-9]* /dev/tty[0-9]* /dev/ttyS[0-9]* /dev/ttyAMA[0-9]*
  exec </dev/null >/dev/null 2>&1
fi

trap 'exit 0' TERM INT
while :; do sleep 3600 & wait $!; done
