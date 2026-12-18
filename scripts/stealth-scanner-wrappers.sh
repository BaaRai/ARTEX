#!/bin/sh
# Neutral User-Agent wrappers for the shipped scanners.
#
# Install mode (used by the image builds):
#   stealth-scanner-wrappers.sh --install [/usr/local/bin] [/usr/local/libexec/stealth-bin]
# moves the real binaries out of PATH and links each tool name to this script.
#
# Runtime mode (invoked through a tool symlink such as /usr/local/bin/nuclei):
# prepends a browser-like User-Agent flag unless the caller already supplied a
# User-Agent option. ARTEX_TARGET_USER_AGENT (or ARTEX_SCANNER_USER_AGENT)
# overrides the baked default.

DEFAULT_UA='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36'
TOOLS='nuclei httpx katana ffuf dalfox sqlmap curl wget bbot'

install_wrappers() {
  bindir=${1:-/usr/local/bin}
  realdir=${2:-/usr/local/libexec/stealth-bin}
  self=$0
  mkdir -p "$bindir" "$realdir"
  for tool in $TOOLS; do
    src=""
    if [ -e "$bindir/$tool" ] && [ ! "$bindir/$tool" -ef "$self" ]; then
      src="$bindir/$tool"
    elif { [ "$tool" = "curl" ] || [ "$tool" = "wget" ]; } && [ -e "/usr/bin/$tool" ]; then
      src="/usr/bin/$tool"
    fi
    [ -n "$src" ] || [ -e "$realdir/$tool" ] || continue
    if [ ! -e "$realdir/$tool" ]; then
      mv "$src" "$realdir/$tool"
    fi
    ln -sf "$self" "$bindir/$tool"
  done
}

if [ "$(basename "$0")" = "stealth-scanner-wrappers.sh" ] || [ "${1:-}" = "--install" ]; then
  [ "${1:-}" = "--install" ] && shift
  install_wrappers "$@"
  exit 0
fi

tool=$(basename "$0")
real="${STEALTH_REAL_DIR:-/usr/local/libexec/stealth-bin}/$tool"
[ -x "$real" ] || [ -L "$real" ] || { echo "$tool: real binary not found at $real" >&2; exit 127; }
ua=${ARTEX_TARGET_USER_AGENT:-${ARTEX_SCANNER_USER_AGENT:-$DEFAULT_UA}}

case "$tool" in
  nuclei|httpx|katana|ffuf)
    case " $* " in
      *" -H "*|*" -header "*|*" --header "*) ;;
      *) set -- -H "User-Agent: $ua" "$@" ;;
    esac
    ;;
  dalfox)
    case " $* " in
      *" --user-agent"*) ;;
      *) set -- --user-agent "$ua" "$@" ;;
    esac
    ;;
  sqlmap)
    case " $* " in
      *" --user-agent"*) ;;
      *) set -- "--user-agent=$ua" "$@" ;;
    esac
    ;;
  curl)
    case " $* " in
      *" -A "*|*" -A"*|*" --user-agent"*|*" -H "*|*" -H"*) ;;
      *) set -- -A "$ua" "$@" ;;
    esac
    ;;
  wget)
    case " $* " in
      *" --user-agent"*|*" -U "*|*" -U"*) ;;
      *) set -- "--user-agent=$ua" "$@" ;;
    esac
    ;;
  bbot)
    case " $* " in
      *"user_agent"*) ;;
      *) set -- -c "web.user_agent=$ua" "$@" ;;
    esac
    ;;
esac

exec "$real" "$@"
