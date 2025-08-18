#!/bin/bash

################################
# 1️⃣ Dependency Vulnerability Scan
################################
echo -e "\n📦 Checking for vulnerable dependencies...\n"
if npm audit --audit-level=moderate; then
  echo "✅ No vulnerable dependencies found."
else
    echo "❌ Vulnerable dependencies found!"
fi

################################
# 2️⃣ Disallow Insecure HTTP URLs
################################
# echo -e "\n🌐 Checking for insecure HTTP calls...\n"
# if grep -R --include="*.ts" --include="**.tsx" "http://" src/; then
#     echo "❌ Insecure HTTP URLs found. Use HTTPS."
# else
#     echo "✅ No insecure HTTP URLs found."
# fi

################################
# 4️⃣ Secret Scanning
################################


################################
# 3️⃣ Lint for XSS/Dangerous Patterns
################################

TARGET_DIR="${1:-.}"

# Require GNU grep with PCRE (-P)
if ! grep -P "" <<< "" >/dev/null 2>&1; then
  echo "❌ This script requires GNU grep with PCRE support (-P)."
  echo "   On macOS: brew install grep  (then use ggrep or alias grep='ggrep')"
  exit 1
fi

# Colors (fallback if no TTY)
if [ -t 1 ]; then
  RED=$(tput setaf 1); YEL=$(tput setaf 3); BLU=$(tput setaf 4); GRN=$(tput setaf 2)
  BLD=$(tput bold); RST=$(tput sgr0)
else
  RED=""; YEL=""; BLU=""; GRN=""; BLD=""; RST=""
fi

# Make grep highlight matches
export GREP_COLORS='ms=01;31:mc=01;31:sl=:cx=:fn=01;34:ln=01;35:bn=32:se=36'

# File filters
INCLUDES=( --include='*.js' --include='*.jsx' --include='*.ts' --include='*.tsx' --include='*.html' )
EXCLUDES=(
  --exclude-dir='node_modules' --exclude-dir='dist' --exclude-dir='build' --exclude-dir='.next'
  --exclude-dir='.turbo' --exclude-dir='.git' --exclude-dir='coverage' --exclude-dir='vendor'
  --exclude-dir='.cache' --exclude-dir='out'
)

# Data structure: pattern|description|severity|hint
# Severity: HIGH / MEDIUM / LOW
readarray -t RULES <<'EOF'
# ─── High-risk DOM Sinks ─────────────────────────────────────────────────────
dangerouslySetInnerHTML\b|React dangerouslySetInnerHTML usage|HIGH|Prefer text nodes or sanitize with DOMPurify.
(?<!\.)\binnerHTML\b|Direct innerHTML usage|HIGH|Use textContent or safe templating; sanitize untrusted HTML.
(?<!\.)\bouterHTML\b|Direct outerHTML usage|HIGH|Avoid rewriting HTML with untrusted input.
\binsertAdjacentHTML\b|insertAdjacentHTML usage|HIGH|Avoid inserting unsanitized HTML; consider DOMPurify.
document\.write\s*\(|document.write() usage|HIGH|Avoid document.write; use safe DOM APIs.
eval\s*\(|eval() usage|HIGH|Avoid eval; use safe parsing or whitelisted actions.
new\s+Function\s*\(|Function constructor usage|HIGH|Avoid Function(); it behaves like eval.

# Dangerous timers only when FIRST ARG is a string
setTimeout\s*\(\s*(['"]).*?\1|setTimeout with string argument|HIGH|Use function callbacks, not strings.
setInterval\s*\(\s*(['"]).*?\1|setInterval with string argument|HIGH|Use function callbacks, not strings.

# ─── High-risk Attribute/Protocol Sinks ──────────────────────────────────────
setAttribute\s*\(\s*(['"]).*on[a-zA-Z]+(['"])\s*,|Setting on* event handler via setAttribute|HIGH|Bind real handlers; never map user data to events.
\bsrcdoc\s*=|iframe srcdoc attribute|HIGH|Do not inject untrusted HTML into srcdoc.
(?:href|src)\s*=\s*(['"])\s*javascript:|Inline javascript: URL detected|HIGH|Block javascript: scheme; whitelist http/https/mailto/tel.
setAttribute\s*\(\s*(['"])(?:href|src|srcdoc)\1\s*,\s*|Setting href/src/srcdoc via setAttribute|HIGH|Validate protocols and sanitize content.

# ─── Templating / Fetch-HTML → DOM ───────────────────────────────────────────
innerHTML\s*=\s*`|Template literal into innerHTML|HIGH|Escape/sanitize interpolations or use text nodes.
fetch\s*\(.*\)\s*\.then\(\s*\w+\s*=>\s*\w+\.text\(\)\s*\)\s*\.then\(\s*\w+\s*=>\s*[^;]*innerHTML|AJAX HTML → innerHTML|HIGH|Never pipe raw HTML to DOM; sanitize or use server-side rendering.

# ─── Sources (DOM XSS sources) ───────────────────────────────────────────────
location\.(?:search|hash|href)\b|Reads from location (search/hash/href)|MEDIUM|Treat as untrusted; sanitize or parse safely.
document\.(?:URL|documentURI|referrer)\b|Reads from document URL/URI/referrer|MEDIUM|Treat as untrusted; sanitize/validate.
window\.name\b|Reads from window.name|MEDIUM|Treat as untrusted; sanitize/validate.

# ─── SVG / File-based HTML Injections ────────────────────────────────────────
<\s*svg\b|Inline SVG (possible script)|MEDIUM|Avoid untrusted inline SVG; sanitize or render as image.
# If you allow user uploads:
\.svg(\?|$)|Loading external SVG|MEDIUM|Serving user SVG inline can execute scripts; sanitize or use <img> with correct headers.

# ─── Framework-specific pitfalls ─────────────────────────────────────────────
v-html\b|Vue v-html usage|MEDIUM|Avoid v-html on untrusted input; sanitize first.
bypassSecurityTrust(?:Html|Url|Script)\b|Angular DomSanitizer bypass|HIGH|Avoid bypass unless strictly necessary and pre-sanitized.
[Ss]anitizeHtml\s*\(|Custom sanitizeHtml usage|LOW|Verify sanitizer is robust; consider DOMPurify.
DOMPurify\.sanitize\s*\(\s*[^)]*?\bALLOWED_URI_REGEXP\b|DOMPurify custom allowlist|LOW|Ensure allowlist isn't overly permissive.

# ─── Miscellaneous ──────────────────────────────────────────────────────────
http:\/\/|Insecure HTTP URL|MEDIUM|Use HTTPS; never allow http: in user input.

password\s*=\s*['"][^'"]*['"]|Plaintext password in code|HIGH|Never hardcode passwords; use environment variables or secure vaults.
token\s*=\s*['"][^'"]*['"]|Hardcoded token in code|HIGH|Never hardcode tokens; use environment variables or secure vaults.
EOF

# Storage for results
TMP_REPORT="$(mktemp -t xss-scan.XXXXXX)"
trap 'rm -f "$TMP_REPORT"' EXIT

TOTAL_MATCHES=0
COUNT_HIGH=0
COUNT_MED=0
COUNT_LOW=0

scan_rule () {
  local pattern="$1"
  local description="$2"
  local severity="$3"
  local hint="$4"

  # Run grep with colorized matches
  local matches
  set +e
  matches=$(grep -rInP --color=always "${EXCLUDES[@]}" "${INCLUDES[@]}" "$pattern" "$TARGET_DIR" 2>/dev/null)
  local status=$?
  set -e

  if [ $status -eq 0 ] && [ -n "$matches" ]; then
    case "$severity" in
      HIGH)  echo -e "${RED}${BLD}❗ HIGH${RST} ${BLD}- $description${RST}";;
      MEDIUM)echo -e "${YEL}${BLD}⚠  MEDIUM${RST} ${BLD}- $description${RST}";;
      LOW)   echo -e "${BLU}${BLD}ℹ  LOW${RST} ${BLD}- $description${RST}";;
    esac
    echo -e "   ${BLD}Hint:${RST} $hint"
    echo "$matches" | sed 's/^/   /'
    echo ""

    local count
    count=$(echo "$matches" | wc -l | tr -d ' ')
    TOTAL_MATCHES=$((TOTAL_MATCHES + count))
    case "$severity" in
      HIGH)   COUNT_HIGH=$((COUNT_HIGH + count));;
      MEDIUM) COUNT_MED=$((COUNT_MED + count));;
      LOW)    COUNT_LOW=$((COUNT_LOW + count));;
    esac

    # Append to report
    {
      echo "SEVERITY: $severity"
      echo "DESC: $description"
      echo "HINT: $hint"
      echo "$matches"
      echo ""
    } >> "$TMP_REPORT"
  fi
}

echo -e "\n🔍 ${BLD}Checking for patterns that may lead to XSS vulnerabilities...${RST}\n"
echo -e "Target: ${BLD}$TARGET_DIR${RST}\n"

# Iterate rules
for line in "${RULES[@]}"; do
  # Skip comments/empty
  [[ -z "$line" || "$line" =~ ^# ]] && continue
  IFS='|' read -r pattern description severity hint <<< "$line"
  scan_rule "$pattern" "$description" "$severity" "$hint"
done

# Summary
echo -e "${BLD}──────────────── Summary ────────────────${RST}"
printf "  %b%10s%b : %d\n" "$RED$BLD" "HIGH" "$RST"   "$COUNT_HIGH"
printf "  %b%10s%b : %d\n" "$YEL$BLD" "MEDIUM" "$RST" "$COUNT_MED"
printf "  %b%10s%b : %d\n" "$BLU$BLD" "LOW" "$RST"    "$COUNT_LOW"
echo    "  ---------------------------"
printf "  %b%10s%b : %d\n\n" "$GRN$BLD" "TOTAL" "$RST" "$TOTAL_MATCHES"

if [ "$TOTAL_MATCHES" -gt 0 ]; then
  echo -e "Tip: Review HIGH first. Consider auto-fixes like replacing innerHTML with textContent and adding DOMPurify where HTML is necessary."
  exit 1
else
  echo -e "${GRN}✅ No suspicious patterns found (in configured rules).${RST}"
fi

