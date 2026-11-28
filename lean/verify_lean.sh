#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LEAN_FILE="${SCRIPT_DIR}/PQAuditCore.lean"
LEAN_BIN="${LEAN_BIN:-$(command -v lean || echo /opt/homebrew/bin/lean)}"

echo "=== PQ-Audit Hardened Lean 4 Formal Verification & External Axiom Audit ==="
echo "Toolchain: $("${LEAN_BIN}" --version)"
echo "Target:    ${LEAN_FILE}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT
DECLS_FILE="${TMP_DIR}/decls.txt"

# 1. String/char/raw-string/nested-comment-aware syntactic hygiene + exact public declaration extraction
python3 - "${LEAN_FILE}" > "${DECLS_FILE}" <<'PY'
import re, sys

src = open(sys.argv[1], encoding="utf-8").read()

# Pass 1: Strip comments while accurately tracking normal strings, raw strings r#*"..."#*, and char literals '...'
out = []
i, n, cdepth = 0, len(src), 0
while i < n:
    ch = src[i]
    if cdepth > 0:
        if src[i:i+2] == "/-":
            cdepth += 1
            i += 2
        elif src[i:i+2] == "-/":
            cdepth -= 1
            i += 2
        else:
            if ch == "\n":
                out.append("\n")
            i += 1
        continue

    if src[i:i+2] == "--":
        while i < n and src[i] != "\n":
            i += 1
        continue
    if src[i:i+2] == "/-":
        cdepth = 1
        i += 2
        continue

    # Raw string literal: r#*"..."#*
    if ch == "r":
        mraw = re.match(r'r(#*)"', src[i:])
        if mraw and (i == 0 or not (src[i-1].isalnum() or src[i-1] in "_'")):
            hashes = mraw.group(1)
            end_pat = '"' + hashes
            start_body = i + len(mraw.group(0))
            end_pos = src.find(end_pat, start_body)
            if end_pos == -1:
                print("FAIL: Unterminated raw string literal", file=sys.stderr)
                sys.exit(1)
            out.append('""')
            i = end_pos + len(end_pat)
            continue

    # Standard string literal: "..."
    if ch == '"':
        i += 1
        while i < n:
            if src[i] == "\\" and i + 1 < n:
                i += 2
                continue
            if src[i] == '"':
                i += 1
                break
            i += 1
        out.append('""')
        continue

    # Char literal: 'a' or '\n' or '\'' (distinguished from identifier primes like h')
    if ch == "'" and (i == 0 or not (src[i-1].isalnum() or src[i-1] in "_'")):
        if i + 2 < n and src[i+1] == "\\":
            j = i + 3
            while j < n and src[j] != "'" and src[j] != "\n":
                j += 1
            if j < n and src[j] == "'":
                out.append("' '")
                i = j + 1
                continue
        elif i + 2 < n and src[i+2] == "'":
            out.append("' '")
            i = i + 3
            continue

    out.append(ch)
    i += 1

code = "".join(out)

# Pass 2: Check strictly forbidden tokens (including metaprogramming / import / compiler-trust bypasses)
forbidden = re.findall(
    r"(?:\b(?:sorry|admit|sorryAx|native_decide|axiom|implemented_by|extern|unsafe|"
    r"Lean\.trustCompiler|Lean\.ofReduceBool|Lean\.ofReduceNat|debug\.skipKernelTC|"
    r"run_cmd|run_meta|elab|macro|syntax|initialize|builtin_initialize|import|opaque)\b|"
    r"#(?:eval|print|check|reduce)\b)",
    code,
)
if forbidden:
    print(f"FAIL: Forbidden Lean tokens detected in executable code: {sorted(set(forbidden))}", file=sys.stderr)
    sys.exit(1)

# Pass 3: Split top-level commands at bracket depth 0 (prevents single-line smuggling)
inline_re = re.compile(
    r"(?:(?:private|protected|noncomputable|scoped|local|partial|unsafe)\s+)*"
    r"(?P<kw>theorem|lemma|def|abbrev|structure|inductive|class|instance|example|"
    r"notation|infixl|infixr|infix|prefix|postfix|variable|include|omit|universe|"
    r"set_option|namespace|section|mutual|end)\b"
)
split_out = []
j, mlen, bdepth, has_code = 0, len(code), 0, False
while j < mlen:
    c = code[j]
    if c in "([{⟨":
        bdepth += 1
        has_code = True
        split_out.append(c)
        j += 1
        continue
    if c in ")]}⟩":
        if bdepth > 0:
            bdepth -= 1
        has_code = True
        split_out.append(c)
        j += 1
        continue
    if c == "\n":
        has_code = False
        split_out.append(c)
        j += 1
        continue
    if bdepth == 0 and c not in " \t\r":
        prev_c = code[j - 1] if j > 0 else " "
        if not has_code or not (prev_c.isalnum() or prev_c in "_'."):
            mm = inline_re.match(code, j)
            if mm:
                if has_code:
                    split_out.append("\n")
                split_out.append(mm.group(0))
                j = mm.end()
                has_code = True
                continue
    if c not in " \t\r":
        has_code = True
    split_out.append(c)
    j += 1
code = "".join(split_out)

# Strip top-level @[ ... ] attributes (supporting nested brackets and multi-line attributes)
def strip_leading_attrs(text: str) -> str:
    res, k, L = [], 0, len(text)
    while k < L:
        if text[k:k+2] == "@[":
            depth = 1
            k += 2
            while k < L and depth > 0:
                if text[k] == "[":
                    depth += 1
                elif text[k] == "]":
                    depth -= 1
                k += 1
            res.append(" ")
        else:
            res.append(text[k])
            k += 1
    return "".join(res)

code = strip_leading_attrs(code)

# Pass 4: Collect EVERY public theorem/lemma (Unicode & guillemet-aware, exact namespace stack)
decl_re = re.compile(
    r"^\s*(?P<mods>(?:(?:private|protected|noncomputable|scoped|local)\s+)*)"
    r"(?P<kind>theorem|lemma|namespace|section|mutual|end)\b"
    r"(?:\s+(?P<name>(?:«[^»]+»|[^\s:({\[]+)))?"
)
scope = []
pub = []
for line in code.splitlines():
    m = decl_re.match(line)
    if not m:
        continue
    kind = m.group("kind")
    raw_name = (m.group("name") or "").strip()
    if kind == "namespace" and raw_name:
        for seg in raw_name.split("."):
            scope.append(("namespace", seg))
    elif kind == "section":
        scope.append(("section", raw_name))
    elif kind == "mutual":
        scope.append(("mutual", ""))
    elif kind == "end":
        if raw_name:
            segs = raw_name.split(".")
            for seg in reversed(segs):
                if any(nm == seg for _, nm in scope):
                    while scope:
                        _, popped = scope.pop()
                        if popped == seg:
                            break
        elif scope:
            scope.pop()
    elif kind in ("theorem", "lemma") and raw_name:
        mods = set(m.group("mods").split())
        if "private" not in mods:
            if raw_name.startswith("_root_."):
                pub.append(raw_name[len("_root_."):])
            else:
                ns = ".".join(nm for sk, nm in scope if sk == "namespace" and nm)
                pub.append(f"{ns}.{raw_name}" if ns else raw_name)

if not pub:
    print("FAIL: No public theorems found!", file=sys.stderr)
    sys.exit(1)
print("\n".join(pub))
PY

echo "Syntactic hygiene: PASS (0 sorry, 0 admit, 0 native_decide, 0 axiom, 0 unsafe, 0 macro/elab/import, 0 embedded #print)"

# 2. Externally append `#print axioms` for EVERY public theorem and compile with -DwarningAsError=true
TMP_CHECK="${TMP_DIR}/check.lean"
cp "${LEAN_FILE}" "${TMP_CHECK}"
{
  echo ""
  echo "-- EXTERNALLY INJECTED AXIOM AUDIT BY verify_lean.sh"
  while IFS= read -r thm; do
    [ -n "${thm}" ] && echo "#print axioms ${thm}"
  done < "${DECLS_FILE}"
} >> "${TMP_CHECK}"

set +e
OUTPUT="$("${LEAN_BIN}" -DwarningAsError=true "${TMP_CHECK}" 2>&1)"
RC=$?
set -e
echo "${OUTPUT}"
if [ "${RC}" -ne 0 ]; then
  echo "FAIL: Lean kernel returned exit code ${RC}" >&2
  exit "${RC}"
fi

# 3. Verify ZERO warnings and 100% exact qualified coverage using standard axioms ONLY
python3 - "${OUTPUT}" "${DECLS_FILE}" <<'PY'
import re, sys

output = sys.argv[1]
public_theorems = [x.strip() for x in open(sys.argv[2], encoding="utf-8").read().splitlines() if x.strip()]
allowed = {"propext", "Classical.choice", "Quot.sound"}

if re.search(r"\bwarning:", output, re.IGNORECASE):
    print("FAIL: Lean emitted warnings (fail-closed)!", file=sys.stderr)
    sys.exit(1)

joined = re.sub(r",\s*\n\s*", ", ", output)
joined = re.sub(r"depends on axioms:\s*\n\s*\[", "depends on axioms: [", joined)

parsed = {}
for line in joined.splitlines():
    s = line.strip()
    if "depends on axioms:" in s:
        m = re.search(r"'([^']+)'\s+depends on axioms:\s*\[([^\]]*)\]", s)
        if not m:
            print(f"FAIL: Unparseable #print axioms line: {s}", file=sys.stderr)
            sys.exit(1)
        thm = m.group(1).strip()
        used = {x.strip() for x in m.group(2).split(",") if x.strip()}
        bad = used - allowed
        if bad:
            print(f"FAIL: Disallowed kernel axioms {bad} in theorem '{thm}': {s}", file=sys.stderr)
            sys.exit(1)
        parsed[thm] = sorted(used)
    elif "does not depend on any axioms" in s:
        m0 = re.search(r"'([^']+)'\s+does not depend on any axioms", s)
        if not m0:
            print(f"FAIL: Unparseable zero-axiom line: {s}", file=sys.stderr)
            sys.exit(1)
        parsed[m0.group(1).strip()] = []

if not parsed:
    print("FAIL: No #print axioms lines captured!", file=sys.stderr)
    sys.exit(1)

missing = [thm for thm in public_theorems if thm not in parsed]
if missing:
    print(f"FAIL: Public theorems missing from external #print axioms output: {missing}", file=sys.stderr)
    sys.exit(1)

print(f"=== PASS: {len(parsed)}/{len(public_theorems)} public theorems compiled with -DwarningAsError=true & 100% externally axiom-checked (0 sorry, standard axioms ONLY) ===")
PY
