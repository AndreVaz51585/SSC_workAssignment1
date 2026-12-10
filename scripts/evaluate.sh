#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if ! docker info >/dev/null 2>&1; then
  echo "Docker daemon is unavailable. Start Docker Desktop, then rerun this script." >&2
  exit 1
fi
mkdir -p docs/evaluation build/tmp/test
printf 'RUNNING %s\n' "$(date -u +%FT%TZ)" > docs/evaluation/run-status.txt
trap 'printf "FAILED %s\n" "$(date -u +%FT%TZ)" > docs/evaluation/run-status.txt' ERR
./gradlew test installDist prepareEvaluation --no-daemon --console=plain 2>&1 | tee docs/evaluation/tests.log
source scripts/evaluation-env.sh
docker compose -p ssc-wa2-evaluation -f compose.wa2.yaml --profile evaluation build auth-server 2>&1 | tee docs/evaluation/docker-build.log
docker compose -p ssc-wa2-evaluation -f compose.wa2.yaml --profile evaluation up -d --no-build auth-server stream-server stream-aes128 stream-chacha
# Only the explicit evaluation task contacts these containers and injects test network faults.
./gradlew evaluateContainers --no-daemon --console=plain 2>&1 | tee docs/evaluation/container-run.log
docker compose -p ssc-wa2-evaluation -f compose.wa2.yaml --profile evaluation ps > docs/evaluation/containers.txt
docker compose -p ssc-wa2-evaluation -f compose.wa2.yaml --profile evaluation logs --no-color > docs/evaluation/server-logs.txt
docker image inspect ssc-wa2:local --format '{{.Id}}' > docs/evaluation/image-id.txt
docker info --format 'Docker server={{.ServerVersion}} arch={{.Architecture}} CPUs={{.NCPU}} memoryBytes={{.MemTotal}}' >> docs/evaluation/environment.txt
docker compose -p ssc-wa2-evaluation -f compose.wa2.yaml exec -T auth-server java -version >> docs/evaluation/environment.txt 2>&1
python3 scripts/summarize-evaluation.py
printf 'PASS %s\n' "$(date -u +%FT%TZ)" > docs/evaluation/run-status.txt
echo 'Evaluation complete. CSV/logs: docs/evaluation/. Containers remain available for your terminal/browser demonstration.'
echo 'Stop later: docker compose -p ssc-wa2-evaluation -f compose.wa2.yaml --profile evaluation down'
