#!/usr/bin/env bash
# Build the Lambda package: build/lambda.zip, ready to upload in the console.
#
# It contains the handler, the shared analysis code it imports (events.py,
# geo.py), geoip2 and its dependencies (Linux wheels for the Lambda runtime),
# and the country database. Because of the database, build/ is in .gitignore:
# the zip must never be committed.
#
# Usage, from anywhere (needs dbip-country-lite.mmdb in the project root):
#     ./pipeline/build.sh

set -euo pipefail
cd "$(dirname "$0")/.."

PYTHON_VERSION=3.12          # must match the Lambda runtime (Python 3.12)
PLATFORM=manylinux2014_x86_64  # must match the Lambda architecture (x86_64)

if [ ! -f dbip-country-lite.mmdb ]; then
    echo "dbip-country-lite.mmdb is missing: download it into the project root first." >&2
    exit 1
fi

rm -rf build/lambda build/lambda.zip
mkdir -p build/lambda

# boto3 is already in the Lambda runtime, so only geoip2 is installed
pip install --quiet --target build/lambda \
    --platform "$PLATFORM" --implementation cp --python-version "$PYTHON_VERSION" \
    --only-binary=:all: geoip2

cp pipeline/handler.py analysis/events.py analysis/geo.py dbip-country-lite.mmdb build/lambda/

(cd build/lambda && python -m zipfile -c ../lambda.zip .)
echo "Built build/lambda.zip ($(du -h build/lambda.zip | cut -f1))"

# the publish Lambda (stats.json for the dashboard): no dependencies at all
rm -rf build/publish build/publish.zip
mkdir -p build/publish
cp pipeline/publish.py analysis/events.py build/publish/
(cd build/publish && python -m zipfile -c ../publish.zip .)
echo "Built build/publish.zip ($(du -h build/publish.zip | cut -f1))"
