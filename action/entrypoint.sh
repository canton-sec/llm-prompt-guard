#!/usr/bin/env bash
# GitHub Action entrypoint for llm-prompt-guard
set -euo pipefail

PROMPT="$1"
PROMPT_FILE="$2"
THRESHOLD="$3"
FAIL_ON_DETECTION="$4"

scan_prompt() {
    python -c "
import sys, json
sys.path.insert(0, '/app/src')
from llm_prompt_guard.detector import scan
result = scan('''$1''', threshold=$THRESHOLD)
print(json.dumps(result))
is_inj = result['is_injection']
sys.exit(1 if is_inj else 0)
"
}

if [ -n "$PROMPT_FILE" ] && [ -f "$PROMPT_FILE" ]; then
    echo "::group::Scanning prompts from $PROMPT_FILE"
    INJECTION_COUNT=0
    LINE_NUM=0
    while IFS= read -r line; do
        LINE_NUM=$((LINE_NUM + 1))
        [ -z "$line" ] && continue
        RESULT=$(python -c "
import sys, json
sys.path.insert(0, '/app/src')
from llm_prompt_guard.detector import scan
r = scan('''${line//\'/\'\\\'\'}''', threshold=$THRESHOLD)
print(json.dumps(r))
sys.exit(1 if r['is_injection'] else 0)
" 2>&1 || true)

        if echo "$RESULT" | python -c "import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get('is_injection') else 1)" 2>/dev/null; then
            INJECTION_COUNT=$((INJECTION_COUNT + 1))
            echo "  [DETECTED] Line $LINE_NUM: $(echo "$RESULT" | python -c "import sys,json; print(json.load(sys.stdin)['reasons'])")"
        fi
    done < "$PROMPT_FILE"
    echo "  Scanned $LINE_NUM prompts, $INJECTION_COUNT injection(s) detected"
    echo "::endgroup::"

    if [ "$FAIL_ON_DETECTION" = "true" ] && [ "$INJECTION_COUNT" -gt 0 ]; then
        echo "::error::$INJECTION_COUNT prompt injection(s) detected — blocking CI"
        exit 1
    fi

elif [ -n "$PROMPT" ]; then
    echo "::group::Scanning inline prompt"
    RESULT=$(python -c "
import sys, json
sys.path.insert(0, '/app/src')
from llm_prompt_guard.detector import scan
r = scan('''${PROMPT//\'/\'\\\'\'}''', threshold=$THRESHOLD)
print(json.dumps(r))
" 2>&1)

    echo "$RESULT" | python -c "
import sys, json
d = json.load(sys.stdin)
print(f'  Injection: {d[\"is_injection\"]}')
print(f'  Confidence: {d[\"confidence\"]}')
print(f'  Reasons: {d[\"reasons\"]}')
print(f'  Rule hits: {d[\"rule_hits\"]}')
"

    # Set outputs
    echo "is_injection=$(echo "$RESULT" | python -c "import sys,json; print(json.load(sys.stdin)['is_injection'])")" >> "$GITHUB_OUTPUT"
    echo "confidence=$(echo "$RESULT" | python -c "import sys,json; print(json.load(sys.stdin)['confidence'])")" >> "$GITHUB_OUTPUT"

    echo "::endgroup::"

    if [ "$FAIL_ON_DETECTION" = "true" ]; then
        echo "$RESULT" | python -c "import sys,json; d=json.load(sys.stdin); sys.exit(1 if d['is_injection'] else 0)"
    fi
else
    echo "::error::Either 'prompt' or 'prompt_file' input is required"
    exit 2
fi
