/* scanner.js — GuardRail security checks, injected into page context */

(function runGuardRailScan() {
  const findings = [];
  const loc = window.location;

  function add(severity, title, description, fix) {
    findings.push({ severity, title, description, fix: fix || null });
  }

  // ── 1. HTTPS enforcement ──────────────────────────────────────────────────
  if (loc.protocol === 'http:') {
    add('critical',
      'Unencrypted HTTP connection',
      'This page is served over HTTP. All data (including form submissions and cookies) is transmitted in plain text and can be intercepted by attackers.',
      'Enable HTTPS site-wide and redirect all HTTP traffic to HTTPS. Obtain a free TLS certificate via Let\'s Encrypt.'
    );
  }

  // ── 2. Password field over HTTP ───────────────────────────────────────────
  if (loc.protocol === 'http:') {
    const pwdFields = document.querySelectorAll('input[type="password"]');
    if (pwdFields.length > 0) {
      add('critical',
        'Password field on unencrypted page',
        `Found ${pwdFields.length} password field(s) on an HTTP page. Credentials entered here are sent in plain text.`,
        'Move the login form to an HTTPS page and enforce HSTS to prevent downgrade attacks.'
      );
    }
  }

  // ── 3. Forms submitting to HTTP targets ───────────────────────────────────
  const forms = Array.from(document.querySelectorAll('form'));
  forms.forEach(form => {
    const action = form.getAttribute('action') || '';
    const resolved = action ? new URL(action, loc.href).href : loc.href;
    if (resolved.startsWith('http:')) {
      add('high',
        'Form submits to insecure HTTP endpoint',
        `A form's action resolves to "${resolved.substring(0, 80)}". POST data (including sensitive fields) will be transmitted unencrypted.`,
        'Update the form action to use HTTPS. Enforce HSTS with includeSubDomains to prevent protocol downgrade.'
      );
    }
  });

  // ── 4. Mixed content ──────────────────────────────────────────────────────
  if (loc.protocol === 'https:') {
    const httpSrcs = Array.from(document.querySelectorAll(
      'script[src], img[src], link[href], iframe[src], audio[src], video[src], source[src]'
    )).filter(el => {
      const attr = el.getAttribute('src') || el.getAttribute('href') || '';
      return attr.startsWith('http:');
    });
    if (httpSrcs.length > 0) {
      add('high',
        'Mixed content detected',
        `${httpSrcs.length} resource(s) are loaded over HTTP on an HTTPS page. This exposes users to content injection and man-in-the-middle attacks.`,
        'Change all resource URLs to HTTPS or use protocol-relative URLs (//example.com/...). Check Content-Security-Policy upgrade-insecure-requests directive.'
      );
    }
  }

  // ── 5. Missing Subresource Integrity (SRI) on CDN scripts ────────────────
  const cdnPattern = /https?:\/\/(cdn\.|unpkg\.com|cdnjs\.cloudflare\.com|jsdelivr\.net|ajax\.googleapis\.com)/i;
  const cdnScripts = Array.from(document.querySelectorAll('script[src], link[rel="stylesheet"][href]'))
    .filter(el => {
      const src = el.getAttribute('src') || el.getAttribute('href') || '';
      return cdnPattern.test(src) && !el.getAttribute('integrity');
    });
  if (cdnScripts.length > 0) {
    add('medium',
      'CDN resources missing Subresource Integrity',
      `${cdnScripts.length} external resource(s) are loaded from CDNs without an integrity attribute. A compromised CDN can inject malicious code.`,
      'Generate SHA-384 hashes for each CDN resource and add integrity="sha384-..." crossorigin="anonymous" attributes.'
    );
  }

  // ── 6. Dangerous JavaScript patterns ─────────────────────────────────────
  const scripts = Array.from(document.querySelectorAll('script:not([src])'));
  const scriptText = scripts.map(s => s.textContent).join('\n');

  const dangerousPatterns = [
    { re: /\beval\s*\(/, label: 'eval()' },
    { re: /\.innerHTML\s*=/, label: 'innerHTML assignment' },
    { re: /document\.write\s*\(/, label: 'document.write()' },
    { re: /setTimeout\s*\(\s*['"`]/, label: 'setTimeout with string arg' },
    { re: /setInterval\s*\(\s*['"`]/, label: 'setInterval with string arg' },
  ];

  const found = dangerousPatterns.filter(p => p.re.test(scriptText)).map(p => p.label);
  if (found.length > 0) {
    add('high',
      'Dangerous JavaScript execution patterns',
      `Detected potentially unsafe patterns in inline scripts: ${found.join(', ')}. These can be exploited via XSS if any user input flows into them.`,
      'Replace eval() and string-based timers with safe alternatives. Prefer textContent over innerHTML; use DOMPurify if HTML rendering is required.'
    );
  }

  // ── 7. Unsandboxed external iframes ──────────────────────────────────────
  const iframes = Array.from(document.querySelectorAll('iframe[src]'));
  const unsandboxed = iframes.filter(f => {
    const src = f.getAttribute('src') || '';
    const isExternal = src.startsWith('http') && !src.includes(loc.hostname);
    return isExternal && !f.getAttribute('sandbox');
  });
  if (unsandboxed.length > 0) {
    add('medium',
      'Unsandboxed external iframes',
      `${unsandboxed.length} iframe(s) load external content without a sandbox attribute, allowing the embedded page to execute scripts and access storage.`,
      'Add sandbox="allow-scripts allow-same-origin" (or more restrictive policy) to all external iframes. Use CSP frame-src directive to whitelist allowed origins.'
    );
  }

  // ── 8. Autocomplete on sensitive fields ──────────────────────────────────
  const sensitiveInputs = Array.from(document.querySelectorAll(
    'input[type="password"], input[name*="cvv"], input[name*="card"], input[name*="ssn"], input[id*="cvv"], input[id*="card-number"]'
  )).filter(el => el.getAttribute('autocomplete') !== 'off' && el.getAttribute('autocomplete') !== 'new-password');
  if (sensitiveInputs.length > 0) {
    add('low',
      'Autocomplete enabled on sensitive fields',
      `${sensitiveInputs.length} sensitive input(s) allow browser autocomplete, which may store credit card numbers or passwords in plaintext in the browser.`,
      'Add autocomplete="off" to credit card fields and autocomplete="new-password" to password fields to prevent credential caching.'
    );
  }

  // ── 9. Exposed API keys / secrets in inline scripts ──────────────────────
  const secretPatterns = [
    { re: /sk_live_[A-Za-z0-9]{20,}/, label: 'Stripe live secret key' },
    { re: /AKIA[A-Z0-9]{16}/, label: 'AWS Access Key ID' },
    { re: /ghp_[A-Za-z0-9]{36}/, label: 'GitHub personal access token' },
    { re: /AIza[A-Za-z0-9_-]{35}/, label: 'Google API key' },
    { re: /xox[baprs]-[A-Za-z0-9-]{10,}/, label: 'Slack token' },
    { re: /-----BEGIN (RSA |EC )?PRIVATE KEY-----/, label: 'Private key' },
  ];

  const allText = document.documentElement.innerHTML;
  const leakedSecrets = secretPatterns.filter(p => p.re.test(allText)).map(p => p.label);
  if (leakedSecrets.length > 0) {
    add('critical',
      'Exposed API keys / secrets detected',
      `Potential secret(s) found in page source: ${leakedSecrets.join(', ')}. These credentials can be stolen and used to access external services.`,
      'Remove all secrets from client-side code immediately. Rotate compromised credentials. Store secrets server-side and proxy API calls through your backend.'
    );
  }

  // ── 10. Missing security headers (via meta tags) ──────────────────────────
  const cspMeta = document.querySelector('meta[http-equiv="Content-Security-Policy"]');
  if (!cspMeta) {
    add('medium',
      'No Content-Security-Policy detected',
      'No CSP meta tag found on this page. Without CSP, the browser places no restrictions on script sources, making XSS attacks significantly more effective.',
      'Add a Content-Security-Policy response header (preferred) or <meta http-equiv="Content-Security-Policy"> tag with a strict policy: default-src \'self\'; script-src \'self\'.'
    );
  }

  const xContentType = document.querySelector('meta[http-equiv="X-Content-Type-Options"]');
  const referrer = document.querySelector('meta[name="referrer"]') ||
                   document.querySelector('meta[http-equiv="Referrer-Policy"]');
  if (!xContentType && !referrer) {
    add('low',
      'Missing security meta tags',
      'No X-Content-Type-Options or Referrer-Policy meta tags found. These help prevent MIME sniffing and referrer information leakage.',
      'Add <meta http-equiv="X-Content-Type-Options" content="nosniff"> and <meta name="referrer" content="strict-origin-when-cross-origin"> to the page head.'
    );
  }

  // ── 11. Clickjacking: missing X-Frame-Options ────────────────────────────
  const frameOptions = document.querySelector('meta[http-equiv="X-Frame-Options"]');
  if (!frameOptions && loc.protocol === 'https:') {
    add('low',
      'Possible clickjacking exposure',
      'No X-Frame-Options or frame-ancestors CSP directive detected via meta tags. This page may be embeddable in iframes on other origins, enabling clickjacking.',
      'Set X-Frame-Options: DENY or SAMEORIGIN response header, or use CSP frame-ancestors \'self\' to prevent your page from being iframed.'
    );
  }

  // ── 12. Open redirects via query string ──────────────────────────────────
  const params = new URLSearchParams(loc.search);
  const redirectParams = ['redirect', 'url', 'next', 'return', 'returnUrl', 'goto', 'dest', 'destination'];
  const openRedirect = redirectParams.find(p => {
    const val = params.get(p);
    return val && (val.startsWith('http') || val.startsWith('//'));
  });
  if (openRedirect) {
    add('high',
      'Potential open redirect in URL',
      `The query parameter "${openRedirect}" contains an absolute URL: "${params.get(openRedirect).substring(0, 60)}". If not validated server-side, this enables phishing redirects.`,
      'Validate redirect destinations against a whitelist of allowed domains. Reject any redirect values that are not relative paths or known safe origins.'
    );
  }

  return findings;
})();
