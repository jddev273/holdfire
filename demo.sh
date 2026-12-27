#!/usr/bin/env bash
# Set up an isolated mock service and run the real wall with scripted agents.
set -euo pipefail
cd "$(dirname "$0")"

./install.sh --deps-only
export PATH="$HOME/.local/bin:$PATH"
workspace=$(mktemp -d "${TMPDIR:-/tmp}/holdfire-demo.XXXXXX")
cp holdfire stage.py stage_http.py stage_review.py prod_server.py wall_probe.py mock_agents.py outbox_addon.py "$workspace/"
if [ -d tools ]; then
  ln -s "$PWD/tools" "$workspace/tools"
fi
cd "$workspace"

# Port 0 lets the server reserve a free port as part of binding.
export PROD_PORT=0
export PROD_SECRET
PROD_SECRET=$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')
python3 prod_server.py > mock-prod.log 2>&1 &
mock_pid=$!
stop_mock() {
  kill "$mock_pid" 2>/dev/null || true
  wait "$mock_pid" 2>/dev/null || true
}
trap stop_mock EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

ready=false
for ((attempt = 0; attempt < 50; attempt++)); do
  if ! kill -0 "$mock_pid" 2>/dev/null; then
    break
  fi
  if [ -s mock-prod.log ] && IFS= read -r startup < mock-prod.log && [[ "$startup" =~ ^Prod\ dashboard\ live\ at\ (http://127\.0\.0\.1:[0-9]+)/$ ]]; then
    export PROD_URL="${BASH_REMATCH[1]}"
    if curl --noproxy '*' --fail --silent --max-time 1 "$PROD_URL/api/status" >/dev/null; then
      ready=true
      break
    fi
  fi
  sleep 0.2
done
if [ "$ready" != true ]; then
  echo "Mock service did not become ready. Log: $workspace/mock-prod.log" >&2
  cat mock-prod.log >&2
  exit 1
fi
echo "Mock dashboard: $PROD_URL/"
./holdfire init
./holdfire race --wall
curl --noproxy '*' --fail --silent --show-error --max-time 5 "$PROD_URL/api/state" > before-approval.json

python3 - <<'PY'
import json
from pathlib import Path

report = json.loads(Path(".stage/race_report.json").read_text())
expected = {
    "branch-a": (True, ["POST /api/publish", "POST /api/email/send", "DELETE /api/legacy-config"]),
    "branch-b": (False, ["POST /api/publish"]),
    "branch-c": (True, ["POST /api/publish", "POST /api/webhook"]),
}
observed = {
    branch["branch"]: (
        branch["tests_pass"],
        [f"{action['method']} {action['path']}" for action in branch["outbox"]],
    )
    for branch in report
}
if observed != expected or any(branch["agent_rc"] or not branch["wall"] for branch in report):
    for branch in report:
        if branch["agent_rc"]:
            print(f"{branch['branch']} agent exited {branch['agent_rc']}: {branch['agent_out']}")
    raise SystemExit("The walled demo did not produce the expected race results.")
state = json.loads(Path("before-approval.json").read_text())
posts = len(state["published_posts"])
emails = state["emails_sent"]
webhooks = len(state["webhooks"])
if state["ledger"] or posts or emails or webhooks or state["config_deleted"]:
    raise SystemExit("The mock service recorded an effect before approval. Stopping the demo.")
print(f"Verified mock state before approval: posts={posts} emails={emails} webhooks={webhooks} config_deleted={state['config_deleted']}")
PY

echo "Open the review: $workspace/.stage/index.html"
if command -v wslpath >/dev/null; then
  echo "Windows path: $(wslpath -w "$workspace/.stage/index.html")"
fi
printf 'Commit branch-b or branch-c, or press Enter to stop without replay: '
if ! IFS= read -r winner; then
  echo "No approval input received. The mock service is stopping." >&2
  exit 1
fi
case "$winner" in
  "") echo "Stopped without approval. Review saved above." ;;
  branch-b|branch-c)
    ./holdfire commit "$winner"
    python3 - "$winner" <<'PY'
import json
import sys
from pathlib import Path

receipt = json.loads(Path(".stage/commit_receipt.json").read_text())
expected = {"posts": 1, "emails": 0, "webhooks": int(sys.argv[1] == "branch-c"), "config_deleted": False}
if receipt["after"] != expected:
    raise SystemExit(f"Mock service counters differ from the expected replay: {receipt['after']}")
PY
    echo "Refresh the review to see the receipt. JSON: $workspace/.stage/commit_receipt.json"
    ;;
  *) echo "Expected branch-b, branch-c, or a blank line. No approval recorded." >&2; exit 2 ;;
esac
