#!/bin/sh
# Wazuh parity check (design 9.4.4): every fixture event goes through wazuh-logtest in the
# official manager container, and the rule Wazuh reports for each line is compared with the rule
# mandante's own Sigma engine expects (local/wazuh/expected.tsv).
#
#   python scripts/make_logtest_samples.py     # writes local/wazuh/events.jsonl, expected.tsv
#   sh scripts/run_logtest.sh                  # this script, from any directory
#
# Needs docker. The pinned image is pulled if absent (the only network access); the container
# itself runs with no network. integrations/wazuh/mandante_rules.xml is mounted read-only where
# the image copies custom configuration from at start-up. All lines go through one wazuh-logtest
# session, so correlations see the lines before them. The raw output is kept in
# local/wazuh/logtest-output.txt. The container is removed on exit.
#
# Exit status: 0 every line matches, 1 some lines differ, 2 the run itself failed.

set -eu

IMAGE='wazuh/wazuh-manager:4.14.11@sha256:3d0e5752ea98cb3b036530074cd9851dce6ab1fa01122e0d939226b766389a6d'
RULES_TARGET='/wazuh-config-mount/etc/rules/mandante_rules.xml'
LOGTEST='/var/ossec/bin/wazuh-logtest'
LOGTEST_SOCKET='/var/ossec/queue/sockets/logtest'
WAIT_TRIES=100 # readiness checks, 3 s apart
BASE_RULE=100400

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
RULES="$ROOT/integrations/wazuh/mandante_rules.xml"
WORK="$ROOT/local/wazuh"
EVENTS="$WORK/events.jsonl"
EXPECTED="$WORK/expected.tsv"
OUTPUT="$WORK/logtest-output.txt"
REPORTED="$WORK/logtest-reported.tsv"
NAME="mandante-logtest-$$"

# Git Bash would rewrite container paths such as /var/ossec into Windows paths; the host path
# of the rules file is converted explicitly below instead. No effect on other systems.
MSYS_NO_PATHCONV=1
export MSYS_NO_PATHCONV

fail() {
    printf 'run_logtest: %s\n' "$*" >&2
    exit 2
}

cleanup() {
    docker rm --force "$NAME" >/dev/null 2>&1 || true
}

if ! command -v docker >/dev/null 2>&1; then
    fail "docker is not installed or not on PATH"
fi
if [ ! -f "$RULES" ]; then
    fail "missing $RULES"
fi
if [ ! -s "$EVENTS" ] || [ ! -s "$EXPECTED" ]; then
    fail "missing $EVENTS or $EXPECTED; run: python scripts/make_logtest_samples.py"
fi

HOST_RULES=$RULES
case $(uname -s) in
    MINGW* | MSYS* | CYGWIN*) HOST_RULES=$(cygpath -m "$RULES") ;;
esac

trap cleanup EXIT
trap 'exit 2' HUP INT TERM

printf 'Starting %s\n' "$IMAGE"
docker run --detach --name "$NAME" --network none \
    --mount "type=bind,source=$HOST_RULES,target=$RULES_TARGET,readonly" \
    "$IMAGE" >/dev/null || fail "could not start the manager container"

printf 'Waiting for wazuh-analysisd'
tries=0
until docker exec "$NAME" test -S "$LOGTEST_SOCKET" >/dev/null 2>&1; do
    if [ "$(docker inspect --format '{{.State.Running}}' "$NAME" 2>/dev/null)" != true ]; then
        printf '\n' >&2
        docker logs --tail 40 "$NAME" >&2 || true
        fail "the manager container stopped while starting"
    fi
    tries=$((tries + 1))
    if [ "$tries" -ge "$WAIT_TRIES" ]; then
        printf '\n' >&2
        docker exec "$NAME" tail -n 40 /var/ossec/logs/ossec.log >&2 || true
        fail "the logtest socket did not appear"
    fi
    printf '.'
    sleep 3
done
printf ' ready\n'

if ! docker exec "$NAME" test -f /var/ossec/etc/rules/mandante_rules.xml; then
    fail "mandante_rules.xml was not copied into /var/ossec/etc/rules"
fi

# wazuh-logtest reads stdin line by line until EOF and prints its phases for each event.
status=0
docker exec -i "$NAME" "$LOGTEST" <"$EVENTS" >"$OUTPUT" 2>&1 || status=$?

# One "**Phase 1:" block per event; the first "id:" after "**Phase 3:" is the reported rule.
awk -v q="'" '
    /^\*\*Phase 1:/ { n++; reported[n] = "none"; phase3 = 0; next }
    /^\*\*Phase 3:/ { phase3 = 1; next }
    n > 0 && phase3 && reported[n] == "none" && $1 == "id:" {
        id = $2
        gsub(q, "", id)
        reported[n] = id
    }
    END { for (i = 1; i <= n; i++) printf "%d\t%s\n", i, reported[i] }
' "$OUTPUT" >"$REPORTED"

sent=$(wc -l <"$EVENTS" | tr -d ' ')
seen=$(wc -l <"$REPORTED" | tr -d ' ')
if [ "$seen" -eq 0 ]; then
    fail "wazuh-logtest produced no results (exit $status); see $OUTPUT"
fi
if [ "$seen" -ne "$sent" ]; then
    printf 'run_logtest: %s lines sent, %s results parsed (exit %s); see %s\n' \
        "$sent" "$seen" "$status" "$OUTPUT" >&2
fi

# Columns of expected.tsv: line scenario action call_id expected_rule expected_wazuh sigma_rules.
# A line no Sigma rule matches expects the level-0 base rule; reporting nothing at all is
# counted as the same outcome (no alert) and shown separately.
parity=0
awk -v base="$BASE_RULE" '
    BEGIN { FS = "\t" }
    FNR == NR { reported[$1] = $2; next }
    FNR == 1 { next }
    {
        line = $1; rule = $5; want = $6
        got = (line in reported) ? reported[line] : "missing"
        ok = (got == want) || (want == base && got == "none")
        if (!(rule in total)) order[++kinds] = rule
        total[rule]++
        wazuh[rule] = want
        if (ok) {
            matched[rule]++
            good++
        } else {
            where = sprintf("line %s  %s  %s %s", line, $2, $3, $4)
            bad[++nbad] = sprintf("  %s: expected %s (%s), Wazuh reported %s; Sigma: %s",
                where, want, rule, got, $7)
        }
        if (want == base && got == "none") silent++
        lines++
    }
    END {
        printf "\n%-9s %-7s %6s %8s\n", "expected", "wazuh", "lines", "matched"
        for (i = 1; i <= kinds; i++) {
            rule = order[i]
            printf "%-9s %-7s %6d %8d\n", rule, wazuh[rule], total[rule], matched[rule]
        }
        printf "\nparity: %d of %d lines match", good, lines
        if (silent) printf " (%d lines with no rule shown counted as the base rule)", silent
        printf "\n"
        if (nbad) {
            printf "\n%d difference(s):\n", nbad
            for (i = 1; i <= nbad; i++) print bad[i]
        }
        exit (nbad > 0 ? 1 : 0)
    }
' "$REPORTED" "$EXPECTED" || parity=$?

printf '\nraw wazuh-logtest output: %s\n' "$OUTPUT"
exit "$parity"
