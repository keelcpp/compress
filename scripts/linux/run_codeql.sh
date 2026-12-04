#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
REPO_NAME="$(basename "${REPO_ROOT}")"
BUILD_ROOT="${REPO_ROOT}/build-codeql"
CMAKE_BUILD_DIR="${BUILD_ROOT}/build"
DB_DIR="${BUILD_ROOT}/db"
REPORT_DIR="${BUILD_ROOT}/report"

SUITE="security-extended"
INCLUDE_TESTS=0
REUSE_DB=0
CLEAN=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        -s|--suite)         SUITE="$2"; shift 2 ;;
        --include-tests)    INCLUDE_TESTS=1; shift ;;
        --reuse-db)         REUSE_DB=1; shift ;;
        --clean)            CLEAN=1; shift ;;
        *) echo "Unknown argument: $1" >&2; exit 1 ;;
    esac
done

case "${SUITE}" in
    code-scanning|security-extended|security-and-quality|code-quality) ;;
    *) echo "Unsupported suite '${SUITE}'. Choose: code-scanning, security-extended, security-and-quality, code-quality." >&2; exit 1 ;;
esac

CODEQL_BIN=""
if [[ -n "${CODEQL_DIR:-}" && -x "${CODEQL_DIR}/codeql" ]]; then
    CODEQL_BIN="${CODEQL_DIR}/codeql"
elif command -v codeql >/dev/null 2>&1; then
    CODEQL_BIN="$(command -v codeql)"
elif [[ -x "${HOME}/.local/share/codeql/codeql" ]]; then
    CODEQL_BIN="${HOME}/.local/share/codeql/codeql"
fi

if [[ -z "${CODEQL_BIN}" ]]; then
    echo "CodeQL CLI (codeql) not found. Install CodeQL Bundle or set CODEQL_DIR." >&2
    exit 1
fi

[[ "${CLEAN}" -eq 1 ]] && rm -rf "${BUILD_ROOT}"
mkdir -p "${CMAKE_BUILD_DIR}" "${REPORT_DIR}"
JOBS="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)"

if [[ "${REUSE_DB}" -eq 1 && -f "${DB_DIR}/codeql-database.yml" ]]; then
    echo "==> [${REPO_NAME}] Reusing existing CodeQL database in build-codeql/db..."
else
    echo "==> [${REPO_NAME}] Configuring & pre-building dependencies..."
    CMAKE_ARGS=(-S "${REPO_ROOT}" -B "${CMAKE_BUILD_DIR}" -DCMAKE_BUILD_TYPE=Release)
    if [[ "${INCLUDE_TESTS}" -eq 0 ]]; then
        UPPER_NAME="$(echo "${REPO_NAME}" | tr '[:lower:]-' '[:upper:]_')"
        CMAKE_ARGS+=("-DKEEL_${UPPER_NAME}_BUILD_TESTS=OFF" "-DSTEM_${UPPER_NAME}_BUILD_TESTS=OFF")
    fi
    cmake "${CMAKE_ARGS[@]}"
    cmake --build "${CMAKE_BUILD_DIR}" -j "${JOBS}"

    # Remove only top-level repository object files so _deps stay pre-built
    if [[ -d "${CMAKE_BUILD_DIR}/CMakeFiles" ]]; then
        find "${CMAKE_BUILD_DIR}/CMakeFiles" -maxdepth 4 \( -name '*.o' -o -name '*.obj' \) -delete
    fi

    TRACE_SH="${BUILD_ROOT}/trace_build.sh"
    cat > "${TRACE_SH}" <<EOF
#!/usr/bin/env bash
set -euo pipefail
cmake --build "${CMAKE_BUILD_DIR}" -j "${JOBS}"
EOF
    chmod +x "${TRACE_SH}"

    echo "==> [${REPO_NAME}] Creating CodeQL database..."
    "${CODEQL_BIN}" database create "${DB_DIR}" \
        --language=cpp \
        --source-root="${REPO_ROOT}" \
        --threads=0 \
        --overwrite \
        --command="${TRACE_SH}"
fi

SUITE_SPEC="codeql/cpp-queries:codeql-suites/cpp-${SUITE}.qls"
RAW_SARIF="${REPORT_DIR}/codeql-${SUITE}-raw.sarif"
OUT_SARIF="${REPORT_DIR}/codeql-${SUITE}.sarif"
OUT_TXT="${REPORT_DIR}/codeql-${SUITE}.txt"
rm -f "${RAW_SARIF}" "${OUT_SARIF}" "${OUT_TXT}"

echo "==> [${REPO_NAME}] Analyzing CodeQL database (${SUITE})..."
"${CODEQL_BIN}" database analyze "${DB_DIR}" "${SUITE_SPEC}" \
    --format=sarifv2.1.0 \
    --sarif-add-snippets \
    --threads=0 \
    --output="${RAW_SARIF}"

python3 - "${RAW_SARIF}" "${OUT_SARIF}" "${OUT_TXT}" "${REPO_ROOT}" "${INCLUDE_TESTS}" "${REPO_NAME}" "${SUITE}" <<'PY'
import json
import os
import sys

raw_path, out_sarif, out_txt, repo_root, inc_tests, repo_name, suite = sys.argv[1:8]
allowed = ["include/", "src/"] + (["tests/"] if inc_tests == "1" else [])
repo_uri = "file:///" + repo_root.replace("\\", "/").strip("/") + "/"
ignore_rules = {"cpp/poorly-documented-function"}
ignore_file = os.path.join(repo_root, ".codeqlignore")
if os.path.isfile(ignore_file):
    with open(ignore_file, "r", encoding="utf-8") as ig:
        for ln in ig:
            s = ln.strip()
            if s and not s.startswith("#"):
                ignore_rules.add(s)

with open(raw_path, "r", encoding="utf-8") as f:
    sarif = json.load(f)

summary = []
for run in sarif.get("runs", []):
    kept = []
    for res in run.get("results", []) or []:
        locs = res.get("locations") or []
        if not locs:
            continue
        phys = locs[0].get("physicalLocation") or {}
        art = phys.get("artifactLocation") or {}
        uri = (art.get("uri") or "").replace("\\", "/")
        if uri.lower().startswith(repo_uri.lower()):
            uri = uri[len(repo_uri):]
        uri = uri.lstrip("/")
        if not any(uri.startswith(p) for p in allowed):
            continue
        rule = res.get("ruleId", "unknown")
        if rule in ignore_rules or f"{rule}:{uri}" in ignore_rules:
            continue
        kept.append(res)
        reg = phys.get("region") or {}
        line = reg.get("startLine", 1)
        col = reg.get("startColumn", 1)
        lvl = res.get("level", "warning")
        msg = ((res.get("message") or {}).get("text") or "").replace("\r", " ").replace("\n", " ")
        summary.append(f"[{rule}] ({lvl}) {uri}:{line}:{col}: {msg}")
    run["results"] = kept

with open(out_sarif, "w", encoding="utf-8") as f:
    json.dump(sarif, f, ensure_ascii=False, indent=2)

if summary:
    with open(out_txt, "w", encoding="utf-8") as f:
        f.write("\n".join(summary) + "\n")
    print(f"\n==> [{repo_name}] CodeQL found {len(summary)} issue(s) ({suite}):", file=sys.stderr)
    for s in summary:
        print(f"  {s}", file=sys.stderr)
    print(f"\nSARIF report: {out_sarif}", file=sys.stderr)
    sys.exit(2)
else:
    with open(out_txt, "w", encoding="utf-8") as f:
        f.write(f"PASSED (0 findings for {suite})\n")
    print(f"==> [{repo_name}] CodeQL PASSED (0 findings for {suite})")
    print(f"    SARIF report: {out_sarif}")
    sys.exit(0)
PY
