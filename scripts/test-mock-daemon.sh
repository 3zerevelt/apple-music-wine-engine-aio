#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Offline deterministic smoke test exercising:
#   1. upstream/wine-engine/test/mock-daemon.mjs HTTP API (auth, controls, long-poll, hang, restart, seamless, quit)
#   2. packaging/agent/bin/amctl against a synthetic Wine prefix token file
#   3. packaging/agent/bin/amd failure retries, recovery record schema, and credential redaction
#   4. packaging/bin/launcher.sh CLI metadata/status/audio-probe endpoints
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
MOCK_JS="$REPO_ROOT/upstream/wine-engine/test/mock-daemon.mjs"
AMCTL="$REPO_ROOT/packaging/agent/bin/amctl"

SETUP_BIN=""
REQUIRE_SETUP_BIN=0

usage() {
    cat <<'EOF'
Usage: scripts/test-mock-daemon.sh [options]

Options:
  --setup-bin PATH       Path to compiled aio-setup binary (auto-detected if omitted)
  --require-setup-bin    Fail if no compiled aio-setup binary is available
  -h, --help             Show this help
EOF
}

die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

say() {
    printf '==> %s\n' "$*" >&2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --setup-bin)
            [ $# -ge 2 ] || die "--setup-bin requires an argument"
            SETUP_BIN="$2"
            shift 2
            ;;
        --require-setup-bin)
            REQUIRE_SETUP_BIN=1
            shift
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        *)
            die "unknown option: $1"
            ;;
    esac
done

for tool in node curl python3 flock; do
    command -v "$tool" >/dev/null 2>&1 || die "missing required tool: $tool"
done

# Isolate offline mock test from caller Wine/engine environment variables.
unset WINE WINESERVER WINEPREFIX WINEARCH \
    AM_WINE_DIR AM_ENGINE_DIR AM_SETUP_BIN AM_BUNDLE_DIR \
    AM_KEEP_WINESERVER AM_AUDIO_RATE AM_MIX_RATE_SWITCH \
    AM_LOCK_HELD AM_PORT AM_PREFIX AM_CACHE_DIR AM_CONFIG_DIR \
    AM_LOG_DIR AM_NO_RECOVERY_UI

[ -f "$MOCK_JS" ] || die "missing mock daemon: $MOCK_JS"
[ -x "$AMCTL" ] || die "missing amctl: $AMCTL"

if [ -z "$SETUP_BIN" ]; then
    for cand in \
        "$REPO_ROOT/dist/setup/bin/aio-setup" \
        "$REPO_ROOT/tools/aio-setup/target/x86_64-unknown-linux-musl/release/aio-setup" \
        "$REPO_ROOT/tools/aio-setup/target/release/aio-setup"; do
        if [ -x "$cand" ]; then
            SETUP_BIN="$cand"
            break
        fi
    done
fi

if [ -n "$SETUP_BIN" ]; then
    SETUP_BIN="$(readlink -f "$SETUP_BIN")"
    [ -x "$SETUP_BIN" ] || die "setup binary is not executable: $SETUP_BIN"
elif [ "$REQUIRE_SETUP_BIN" -eq 1 ]; then
    die "no compiled aio-setup binary found (build with scripts/build-setup.sh or pass --setup-bin)"
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/aio-mock-smoke.XXXXXX")"
MOCK_PID=""
cleanup() {
    if [ -n "$MOCK_PID" ]; then
        kill "$MOCK_PID" 2>/dev/null || true
        wait "$MOCK_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
}
trap cleanup EXIT

PORT="$(node -e '
const net = require("net");
const s = net.createServer();
s.listen(0, "127.0.0.1", () => {
  console.log(s.address().port);
  s.close();
});
')"

say "starting upstream mock-daemon.mjs on 127.0.0.1:$PORT"
MOCK_AUTOPLAY=1 MOCK_SHUFFLE=tracks MOCK_REPEAT=all \
    node "$MOCK_JS" "$PORT" >"$TMP/mock.log" 2>&1 &
MOCK_PID=$!

for _ in $(seq 30); do
    if curl -s -o /dev/null -H "Authorization: Bearer mocktoken" "http://127.0.0.1:$PORT/status"; then
        break
    fi
    kill -0 "$MOCK_PID" 2>/dev/null || {
        cat "$TMP/mock.log" >&2
        die "mock-daemon exited early"
    }
    sleep 0.1
done

say "checking auth rejection and missing-token handling"
UNAUTH_CODE="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/status")"
[ "$UNAUTH_CODE" = "401" ] || die "expected 401 without token, got $UNAUTH_CODE"

PREFIX="$TMP/prefix"
mkdir -p "$PREFIX"
if AM_PREFIX="$PREFIX" AM_PORT="$PORT" AM_WAIT=0 "$AMCTL" status >/dev/null 2>&1; then
    die "expected amctl status to fail when token file is missing"
fi

TOKEN_DIR="$PREFIX/drive_c/users/tester/AppData/Local/AppleMusicWrapper"
mkdir -p "$TOKEN_DIR"
printf 'mocktoken' >"$TOKEN_DIR/token"

amctl_run() {
    AM_PREFIX="$PREFIX" AM_PORT="$PORT" "$@"
}

mock_post() {
    curl -sS -f -X POST -H "Authorization: Bearer mocktoken" "http://127.0.0.1:$PORT$1" >/dev/null
}

say "exercising packaging/agent/bin/amctl against mock-daemon"
STATUS_INIT="$(amctl_run "$AMCTL" status)"
python3 - "$STATUS_INIT" <<'PYEOF'
import json, sys
s = json.loads(sys.argv[1])
assert s["ready"] is True, s
assert s["signedIn"] is True, s
assert s["shuffle"] == "tracks", s
assert s["repeat"] == "all", s
assert s["autoplay"] is True, s
assert isinstance(s["rev"], int), s
PYEOF

amctl_run "$AMCTL" volume 0.42 >/dev/null
amctl_run "$AMCTL" quality hires >/dev/null
amctl_run "$AMCTL" atmos off >/dev/null
amctl_run "$AMCTL" shuffle off >/dev/null
amctl_run "$AMCTL" repeat off >/dev/null
amctl_run "$AMCTL" crossfade on 6 >/dev/null
AUTOPLAY_OFF="$(amctl_run "$AMCTL" autoplay off)"
python3 - "$AUTOPLAY_OFF" <<'PYEOF'
import json, sys
r = json.loads(sys.argv[1])
assert r.get("ok") is True and r.get("pending") is True, r
PYEOF
amctl_run "$AMCTL" autoplay on >/dev/null

STATUS_AFTER="$(amctl_run "$AMCTL" status)"
REV_BEFORE="$(python3 - "$STATUS_AFTER" <<'PYEOF'
import json, sys
s = json.loads(sys.argv[1])
assert abs(s["volume"] - 0.42) < 1e-6, s
assert s["quality"] == "hires", s
assert s["atmos"] == "off", s
assert s["shuffle"] == "off", s
assert s["repeat"] == "off", s
assert s["crossfade"] == {"on": True, "seconds": 6}, s
print(s["rev"])
PYEOF
)"

say "testing status long-poll (?wait=&rev=)"
amctl_run "$AMCTL" wait "$REV_BEFORE" 5000 >"$TMP/longpoll.json" &
LP_PID=$!
sleep 0.25
amctl_run "$AMCTL" volume 0.55 >/dev/null
wait "$LP_PID"
python3 - "$TMP/longpoll.json" "$REV_BEFORE" <<'PYEOF'
import json, sys
s = json.load(open(sys.argv[1], encoding="utf-8"))
rev_before = int(sys.argv[2])
assert s["rev"] > rev_before, (s["rev"], rev_before)
assert abs(s["volume"] - 0.55) < 1e-6, s
PYEOF
grep -q "status long-poll in use" "$TMP/mock.log" || die "mock-daemon did not record status long-poll"

say "testing watchdog hang, seamless toggle, restart retry, and clean quit"
mock_post "/mock/hang?call=MediaAppExecAgentCommandAsync(5013)"
STATUS_HUNG="$(amctl_run "$AMCTL" status)"
python3 - "$STATUS_HUNG" <<'PYEOF'
import json, sys
s = json.loads(sys.argv[1])
assert s["agentHung"] is True and s["agentPhase"] == "MediaAppExecAgentCommandAsync(5013)", s
PYEOF
mock_post "/mock/hang"
STATUS_RECOVERED="$(amctl_run "$AMCTL" status)"
python3 - "$STATUS_RECOVERED" <<'PYEOF'
import json, sys
s = json.loads(sys.argv[1])
assert s["agentHung"] is False and s["agentPhase"] is None, s
PYEOF

mock_post "/mock/seamless?on=0"
if AM_WAIT=0 amctl_run "$AMCTL" crossfade off >/dev/null 2>&1; then
    die "expected crossfade to fail with 404 when seamless=0"
fi
mock_post "/mock/seamless?on=1"
amctl_run "$AMCTL" crossfade off >/dev/null

mock_post "/mock/restart?ms=1200"
if AM_WAIT=0 amctl_run "$AMCTL" quality lossless >/dev/null 2>&1; then
    die "expected POST /quality during restart window to fail with 503"
fi
AM_WAIT=5 amctl_run "$AMCTL" quality lossless >/dev/null

amctl_run "$AMCTL" stop >/dev/null
amctl_run "$AMCTL" quit >/dev/null
grep -q "POST /stop" "$TMP/mock.log" || die "mock-daemon missing POST /stop"
grep -q "POST /quit" "$TMP/mock.log" || die "mock-daemon missing POST /quit"

if [ -n "$SETUP_BIN" ]; then
    say "exercising packaging/agent/bin/amd retry/recovery and launcher.sh with $SETUP_BIN"
    APP_DIR="$TMP/app"
    BUNDLE="$APP_DIR/resources"
    mkdir -p "$BUNDLE/bin" "$BUNDLE/engine/bin" "$BUNDLE/wine/bin" "$BUNDLE/setup-ui"
    cp -a "$REPO_ROOT/packaging/agent" "$BUNDLE/agent"
    cp "$REPO_ROOT/packaging/bin/launcher.sh" "$APP_DIR/apple-music-wine-engine-aio"
    chmod +x "$APP_DIR/apple-music-wine-engine-aio"
    ln -s "$SETUP_BIN" "$BUNDLE/bin/aio-setup"
    ln -s "$REPO_ROOT/versions.json" "$BUNDLE/versions.json"
    printf 'stub-amd-pe\n' >"$BUNDLE/engine/bin/amd.exe"

    cat >"$BUNDLE/wine/bin/wine" <<'WINEOF'
#!/bin/sh
if [ "${1:-}" = "--version" ]; then
    echo "wine-11.23-mock"
    exit 0
fi
case "${MOCK_WINE_MODE:-timeout}" in
    timeout)
        echo "Cookie: media-user-token=SECRET_TEST_TOKEN_DO_NOT_LEAK"
        echo "GET https://amp-api.music.apple.com/v1/me/library?account=private"
        echo "ampkg: per-track output rate on (AM_AUDIO_RATE=${AM_AUDIO_RATE:-unset})"
        echo "wrapper: SERVE no working agent after 30 s"
        exit 4
        ;;
    port_busy)
        echo "wrapper: SERVE cannot start the server on port 7654"
        exit 1
        ;;
    ready)
        echo "ampkg: per-track output rate on (AM_AUDIO_RATE=${AM_AUDIO_RATE:-unset})"
        echo "wrapper: SERVE ready on 127.0.0.1:7654"
        exit 0
        ;;
esac
exit 1
WINEOF
    cat >"$BUNDLE/wine/bin/wineserver" <<'WSEOF'
#!/bin/sh
# Match real `wineserver -k` when no wineserver is running so am_clean_session does not sleep 4 s per call.
exit 1
WSEOF
    chmod +x "$BUNDLE/wine/bin/wine" "$BUNDLE/wine/bin/wineserver"

    EMPTY_PREFIX="$TMP/amd-empty-prefix"
    CACHE_DIR="$TMP/cache"
    CONFIG_DIR="$TMP/config"
    LOG_DIR="$CACHE_DIR/logs"
    mkdir -p "$CACHE_DIR" "$CONFIG_DIR"

    # Case A: prefix_missing
    set +e
    AM_PREFIX="$EMPTY_PREFIX" AM_CACHE_DIR="$CACHE_DIR" AM_CONFIG_DIR="$CONFIG_DIR" \
        AM_LOG_DIR="$LOG_DIR" AM_NO_RECOVERY_UI=1 AM_BUNDLE_DIR="$BUNDLE" \
        "$BUNDLE/agent/bin/amd" >/dev/null 2>&1
    RC_MISSING=$?
    set -e
    [ "$RC_MISSING" -eq 1 ] || die "expected rc=1 on prefix_missing, got $RC_MISSING"
    python3 - "$CACHE_DIR/engine-startup.json" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d["state"] == "failed", d
assert d["reason"] == "prefix_missing", d
PYEOF

    # Prepare synthetic app dir for retry/failure/ready tests
    FAKE_PREFIX="$TMP/amd-fake-prefix"
    mkdir -p "$FAKE_PREFIX/drive_c/Program Files/AppleMusic"
    printf 'stub-agent\n' >"$FAKE_PREFIX/drive_c/Program Files/AppleMusic/AMPLibraryAgent.exe"

    # Case B: agent_timeout with 3 retries + credential stripping
    set +e
    MOCK_WINE_MODE=timeout AM_PREFIX="$FAKE_PREFIX" AM_CACHE_DIR="$CACHE_DIR" \
        AM_CONFIG_DIR="$CONFIG_DIR" AM_LOG_DIR="$LOG_DIR" AM_NO_RECOVERY_UI=1 \
        AM_BUNDLE_DIR="$BUNDLE" "$BUNDLE/agent/bin/amd" >/dev/null 2>&1
    RC_TIMEOUT=$?
    set -e
    [ "$RC_TIMEOUT" -eq 4 ] || die "expected rc=4 on agent_timeout, got $RC_TIMEOUT"
    python3 - "$CACHE_DIR/engine-startup.json" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d["state"] == "failed", d
assert d["attempt"] == 3 and d["max_attempts"] == 3, d
assert d["reason"] == "agent_timeout", d
tail = "\n".join(d.get("safe_log_tail", []))
assert "ampkg: per-track output rate on" in tail, tail
assert "wrapper: SERVE no working agent" in tail, tail
for forbidden in ("SECRET_TEST_TOKEN_DO_NOT_LEAK", "Cookie:", "amp-api.music.apple.com"):
    assert forbidden not in tail, f"sensitive token leaked into safe_log_tail: {forbidden}"
PYEOF

    # Case C: port_busy (no retry when rc <= 2)
    set +e
    MOCK_WINE_MODE=port_busy AM_PREFIX="$FAKE_PREFIX" AM_CACHE_DIR="$CACHE_DIR" \
        AM_CONFIG_DIR="$CONFIG_DIR" AM_LOG_DIR="$LOG_DIR" AM_NO_RECOVERY_UI=1 \
        AM_BUNDLE_DIR="$BUNDLE" "$BUNDLE/agent/bin/amd" >/dev/null 2>&1
    RC_PORT=$?
    set -e
    [ "$RC_PORT" -eq 1 ] || die "expected rc=1 on port_busy, got $RC_PORT"
    python3 - "$CACHE_DIR/engine-startup.json" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d["state"] == "failed", d
assert d["attempt"] == 1, d
assert d["reason"] == "port_busy", d
PYEOF

    # Case D: clean SERVE ready clears engine-startup.json & maps AM_AUDIO_RATE cleanly
    env -u AM_AUDIO_RATE MOCK_WINE_MODE=ready AM_MIX_RATE_SWITCH=1 AM_PREFIX="$FAKE_PREFIX" \
        AM_CACHE_DIR="$CACHE_DIR" AM_CONFIG_DIR="$CONFIG_DIR" AM_LOG_DIR="$LOG_DIR" \
        AM_NO_RECOVERY_UI=1 AM_BUNDLE_DIR="$BUNDLE" "$BUNDLE/agent/bin/amd" >/dev/null 2>&1
    [ ! -e "$CACHE_DIR/engine-startup.json" ] || die "expected engine-startup.json to be cleared on SERVE ready"
    grep -q 'AM_AUDIO_RATE=track)' "$LOG_DIR/amd.log" || die "expected AM_AUDIO_RATE=track when AM_MIX_RATE_SWITCH=1"

    env -u AM_AUDIO_RATE MOCK_WINE_MODE=ready AM_MIX_RATE_SWITCH=0 AM_PREFIX="$FAKE_PREFIX" \
        AM_CACHE_DIR="$CACHE_DIR" AM_CONFIG_DIR="$CONFIG_DIR" AM_LOG_DIR="$LOG_DIR" \
        AM_NO_RECOVERY_UI=1 AM_BUNDLE_DIR="$BUNDLE" "$BUNDLE/agent/bin/amd" >/dev/null 2>&1
    grep -q 'AM_AUDIO_RATE=unset)' "$LOG_DIR/amd.log" || die "expected AM_AUDIO_RATE unset when AM_MIX_RATE_SWITCH=0"

    MOCK_WINE_MODE=ready AM_MIX_RATE_SWITCH=0 AM_AUDIO_RATE=192000 AM_PREFIX="$FAKE_PREFIX" \
        AM_CACHE_DIR="$CACHE_DIR" AM_CONFIG_DIR="$CONFIG_DIR" AM_LOG_DIR="$LOG_DIR" \
        AM_NO_RECOVERY_UI=1 AM_BUNDLE_DIR="$BUNDLE" "$BUNDLE/agent/bin/amd" >/dev/null 2>&1
    grep -q 'AM_AUDIO_RATE=192000)' "$LOG_DIR/amd.log" || die "expected explicit AM_AUDIO_RATE=192000 preserved"

    MOCK_WINE_MODE=ready AM_MIX_RATE_SWITCH=1 AM_AUDIO_RATE=0 AM_PREFIX="$FAKE_PREFIX" \
        AM_CACHE_DIR="$CACHE_DIR" AM_CONFIG_DIR="$CONFIG_DIR" AM_LOG_DIR="$LOG_DIR" \
        AM_NO_RECOVERY_UI=1 AM_BUNDLE_DIR="$BUNDLE" "$BUNDLE/agent/bin/amd" >/dev/null 2>&1
    grep -q 'AM_AUDIO_RATE=unset)' "$LOG_DIR/amd.log" || die "expected AM_AUDIO_RATE=0 to unset AM_AUDIO_RATE"

    # Case E: launcher.sh CLI endpoints
    BUNDLE_INFO="$(AM_PREFIX="$EMPTY_PREFIX" "$APP_DIR/apple-music-wine-engine-aio" --bundle-info)"
    grep -q '^wine_version=wine-11\.23-mock$' <<<"$BUNDLE_INFO" || die "unexpected --bundle-info wine_version: $BUNDLE_INFO"
    grep -q '^setup_version=aio-setup ' <<<"$BUNDLE_INFO" || die "unexpected --bundle-info setup_version: $BUNDLE_INFO"

    LAUNCHER_STATUS="$(AM_PREFIX="$EMPTY_PREFIX" AM_CONFIG_DIR="$CONFIG_DIR" AM_CACHE_DIR="$CACHE_DIR" \
        "$APP_DIR/apple-music-wine-engine-aio" --status --json)"
    python3 - "$LAUNCHER_STATUS" <<'PYEOF'
import json, sys
s = json.loads(sys.argv[1])
assert s["needs_setup"] is True, s
assert "audio" in s and "settings" in s and "runtime_env" in s, s
PYEOF

    LAUNCHER_AUDIO="$(AM_PREFIX="$EMPTY_PREFIX" "$APP_DIR/apple-music-wine-engine-aio" --audio-probe --json)"
    python3 - "$LAUNCHER_AUDIO" <<'PYEOF'
import json, sys
a = json.loads(sys.argv[1])
assert a["backend"] in ("pipewire-dynamic", "pipewire-fixed", "pulseaudio", "unknown"), a
assert isinstance(a["supports_dynamic_rates"], bool), a
PYEOF
else
    say "skipping amd/launcher aio-setup checks (no aio-setup binary found)"
fi

say "mock-daemon smoke test passed"
