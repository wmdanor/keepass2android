#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=env.sh
source "$REPO_ROOT/scripts/dev/env.sh"

cd "$REPO_ROOT"

echo "=== Running Kp2aAutofillParser.Tests ==="
dotnet test src/Kp2aAutofillParser.Tests/Kp2aAutofillParser.Tests.csproj

if [[ -f "src/Kp2aModern.Tests/Kp2aModern.Tests.csproj" ]]; then
    echo "=== Running Kp2aModern.Tests ==="
    dotnet test src/Kp2aModern.Tests/Kp2aModern.Tests.csproj
fi

if [[ -f "src/Kp2aSimpleLogin.Tests/Kp2aSimpleLogin.Tests.csproj" ]]; then
    echo "=== Running Kp2aSimpleLogin.Tests ==="
    dotnet test src/Kp2aSimpleLogin.Tests/Kp2aSimpleLogin.Tests.csproj
fi
