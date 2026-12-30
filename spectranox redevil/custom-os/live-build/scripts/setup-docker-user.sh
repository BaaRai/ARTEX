#!/usr/bin/env bash
set -euo pipefail

echo "=== Configuring /home/spectranox shell, prompt & aliases ==="
cat > /home/spectranox/.zshrc <<'EOF'
# Spectranox OS Kali+Parrot Docker Workspace (user: spectranox)
setopt HIST_IGNORE_DUPS SHARE_HISTORY AUTO_CD
HISTSIZE=5000
SAVEHIST=10000
HISTFILE=~/.zsh_history
export OLLAMA_HOST="${OLLAMA_HOST:-http://ollama:11434}"
export OS_CONFIG_FILE="/workspace/os-config.env"
PROMPT='%B%F{red}%n@spectranox%f%b:%B%F{cyan}%~%f%b%# '
alias ll='ls -alF --color=auto'
alias ls='ls --color=auto'
alias ai='deepseek-ctl'
EOF

cat > /home/spectranox/.bashrc <<'EOF'
# Spectranox OS Kali+Parrot Docker Workspace (user: spectranox)
export OLLAMA_HOST="${OLLAMA_HOST:-http://ollama:11434}"
export OS_CONFIG_FILE="/workspace/os-config.env"
export PS1='\[\033[1;31m\]\u@spectranox\[\033[0m\]:\[\033[1;36m\]\w\[\033[0m\]\$ '
alias ll='ls -alF --color=auto'
alias ls='ls --color=auto'
alias ai='deepseek-ctl'
EOF

mkdir -p /etc/profile.d /etc/zsh
cat > /etc/profile.d/spectranox-env.sh <<'EOF'
export OLLAMA_HOST="${OLLAMA_HOST:-http://ollama:11434}"
export OS_CONFIG_FILE="/workspace/os-config.env"
EOF
chmod +x /etc/profile.d/spectranox-env.sh
grep -q 'spectranox-env.sh' /etc/zsh/zshenv 2>/dev/null || echo '[ -r /etc/profile.d/spectranox-env.sh ] && . /etc/profile.d/spectranox-env.sh' >> /etc/zsh/zshenv

chown -R spectranox:spectranox /home/spectranox

echo "=== Verifying non-root user 'spectranox' execution & sudo ==="
su - spectranox -c '
set -e
echo "User   : $(whoami)"
echo "Shell  : $SHELL"
echo "Ollama : $OLLAMA_HOST"
echo spectranox | sudo -S id
deepseek-ctl list
anonsurf --help | head -n 1
zuluCrypt-cli --version | head -n 1
nmap --version | head -n 1
'
echo "=== Non-root spectranox verification PASSED ==="
