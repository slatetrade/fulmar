#!/usr/bin/env bash
# One group of the loom models of fulmar-h1's server, or all of them: ci/loom_h1.sh [<group>]
#
# Every model has to be in one group, and ci.yml has to run every group. If not, each group is red.
# Each model has a process of its own. One that fails takes its process with it, and one that never
# ends is stopped: the others still answer.
set -euo pipefail
cd "$(dirname "$0")/.."

# The first word is the group.
groups="\
exchange whole talk cut clock fail handover in_place_echo
parties reading answering window first_read pause unread sends_first drops last_byte_wake
next next_writer next_reader late_reader drop_responder_wake abort_races_with_writer_and_reader
rules each_rule_is_needed"

stop() {
  echo "::error::$*"
  exit 1
}

pick() {
  awk -v group="$1" 'group == "" || $1 == group { $1 = ""; print }' <<< "$groups" | xargs -n1
}
models="$(pick "${1:-}")"
[ -n "$models" ] || stop "there is no group $1"
for g in $(cut -d' ' -f1 <<< "$groups"); do
  grep -qF "ci/loom_h1.sh $g" .github/workflows/ci.yml || stop "ci.yml has to run group $g"
done

model() {
  timeout 20m cargo test -p fulmar-h1 --features tokio --lib --release -- "$@"
}
in_file="$(model --list loom:: | sed -n 's/^driver::server::tests::loom::\(.*\): test$/\1/p' | sort)"
diff <(echo "$in_file") <(pick "" | sort) || stop "every model of loom.rs has to be in one group"

run() {
  model --exact --nocapture "driver::server::tests::loom::$1" \
    || stop "the model $1 has failed, or has not ended in 20 minutes"
}
export -f stop model run
xargs -P "$(nproc)" -I{} bash -c 'run {}' <<< "$models"
