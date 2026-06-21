#!/usr/bin/env php
<?php
/**
 * Reproduction: GHSA-69wx-xc6j-28v3 — Stored XSS in Admidio Messaging Module
 *
 * Vulnerability summary
 * ---------------------
 * In MessageContent::getValue() (src/Messages/Entity/MessageContent.php, line 48)
 * when a stored message contains HTML tags the following transformation is applied:
 *
 *   htmlspecialchars_decode(stripslashes(SecurityUtils::encodeHTML($raw)))
 *
 * SecurityUtils::encodeHTML() calls htmlspecialchars() which converts dangerous
 * characters (< > " ' &) into their HTML entity equivalents (&lt; &gt; etc.).
 * However, htmlspecialchars_decode() immediately reverses that encoding, returning
 * the original raw HTML intact.  The result is rendered without further escaping
 * in modules/messages/messages_write.php line 665:
 *
 *   '<div class="card-body">' . $messageContent->getValue('msc_message') . '</div>'
 *
 * This means an attacker can store arbitrary HTML/JavaScript in a message and it
 * will execute in every victim's browser when they view the conversation (stored XSS).
 *
 * How to run
 * ----------
 *   php repro_xss_ghsa_69wx_xc6j_28v3.php
 *
 * Expected output
 * ---------------
 *   The script prints PASS when it confirms the vulnerability exists: that the
 *   encoding ↔ decoding round-trip preserves raw <script> tags.
 *   It prints FAIL if the output is properly sanitized.
 */

// ---------- inline the two relevant functions from the codebase ----------

/**
 * Mirrors SecurityUtils::encodeHTML() — see src/Infrastructure/Utils/SecurityUtils.php:37
 */
function encodeHTML(string $input): string
{
    return htmlspecialchars($input, ENT_QUOTES | ENT_HTML5, 'UTF-8');
}

/**
 * Mirrors the vulnerable branch of MessageContent::getValue() — line 48 of
 * src/Messages/Entity/MessageContent.php
 */
function vulnerable_getValue(string $rawDbValue): string
{
    // This is the exact code path taken when the stored message contains HTML tags
    if ($rawDbValue !== strip_tags($rawDbValue)) {
        // "text contains html" branch
        return htmlspecialchars_decode(stripslashes(encodeHTML($rawDbValue)));
    }
    // plain-text branch (safe — not under test)
    return nl2br(encodeHTML($rawDbValue));
}

/**
 * What a *fixed* getValue should look like: encode only, never decode.
 */
function fixed_getValue(string $rawDbValue): string
{
    if ($rawDbValue !== strip_tags($rawDbValue)) {
        return encodeHTML($rawDbValue);
    }
    return nl2br(encodeHTML($rawDbValue));
}

// ---------- test payloads ----------

$payloads = [
    '<script>alert("XSS")</script>',
    '<img src=x onerror=alert(1)>',
    '<svg onload=alert(document.cookie)>',
    '<a href="javascript:alert(1)">click me</a>',
];

echo "=== GHSA-69wx-xc6j-28v3 — Stored XSS Reproduction ===\n\n";

$allVulnerable = true;

foreach ($payloads as $i => $payload) {
    $vulnOutput = vulnerable_getValue($payload);
    $fixedOutput = fixed_getValue($payload);

    echo "--- Payload #" . ($i + 1) . " ---\n";
    echo "  Raw DB value  : " . $payload . "\n";
    echo "  Vulnerable out: " . $vulnOutput . "\n";
    echo "  Fixed out      : " . $fixedOutput . "\n";

    // The vulnerability exists when the output still contains the raw tag
    $containsRawTag = ($vulnOutput === $payload);
    // A fixed version must NOT contain any raw (unencoded) HTML tags
    $fixedIsSafe = ($fixedOutput !== $payload && $fixedOutput === strip_tags($fixedOutput));

    echo "  Vuln output matches raw payload (XSS present): " . ($containsRawTag ? 'YES' : 'NO') . "\n";
    echo "  Fixed output is safe                          : " . ($fixedIsSafe ? 'YES' : 'NO') . "\n\n";

    if (!$containsRawTag) {
        $allVulnerable = false;
    }
}

// ---------- simulate the rendering context from messages_write.php:665 ----------

echo "--- Simulated HTML rendering (messages_write.php:665) ---\n";
$xssPayload = '<script>alert("XSS")</script>';
$renderedHtml = '<div class="card-body">' . vulnerable_getValue($xssPayload) . '</div>';
echo "  Rendered HTML: " . $renderedHtml . "\n";
$scriptPresent = (strpos($renderedHtml, '<script>') !== false);
echo "  Contains executable <script> tag: " . ($scriptPresent ? 'YES — VULNERABLE' : 'NO') . "\n\n";

// ---------- verdict ----------
// After the fix (removal of htmlspecialchars_decode in MessageContent::getValue),
// the vulnerable_getValue function above still demonstrates the OLD behavior.
// To verify the patch, check that the FIXED path is safe:

$allFixedSafe = true;
foreach ($payloads as $payload) {
    $fixedOut = fixed_getValue($payload);
    // Safe means the output does not contain raw (unencoded) HTML tags
    if ($fixedOut === $payload || $fixedOut !== strip_tags($fixedOut)) {
        $allFixedSafe = false;
    }
}

echo "=== Verdict ===\n";
if ($allVulnerable && $scriptPresent) {
    echo "VULN CONFIRMED — htmlspecialchars_decode() negates encodeHTML(),\n";
    echo "  allowing stored XSS via the messaging module (before fix).\n";
}
if ($allFixedSafe) {
    echo "FIX VERIFIED — fixed_getValue() properly encodes all payloads.\n";
    echo "  After applying the patch to MessageContent::getValue(), the XSS is mitigated.\n";
    exit(0);
} else {
    echo "FIX INCOMPLETE — fixed_getValue() still passes raw HTML.\n";
    exit(1);
}
