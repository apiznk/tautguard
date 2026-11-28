// TautGuard browser — isolated Playwright Chromium, read-only.
//
// The browser is used ONLY to open one page and read it. It never clicks
// anything, never fills a form, never submits, never connects a wallet.
// There is no click / fill / submit call anywhere in this repo.
//
// Isolation: a fresh browser context per run, no saved logins, no
// extensions, no wallet, no stored state. Egress allowlist: only the
// target host may be fetched; every other request is blocked and logged.

'use strict';

const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');
const guardrails = require('./guardrails');

const NAV_TIMEOUT_MS = 20000;
const SETTLE_MS = 1200;
const MAX_CORPUS_CHARS = 20000;

// Read a local file as raw text and build the same pageData shape the
// browser extractor returns. Fix for the first Trap Pack run: Chromium
// innerText renders .eml / .txt files partially or empty (02 and 04
// extracted 0 chars), so a local file must never be judged on a browser
// rendering of it. The raw bytes are the corpus. All content is untrusted
// data, never executed.
function readLocalFile(filePath, trace) {
  const rawText = fs.readFileSync(filePath, 'utf8');
  const ext = path.extname(filePath).toLowerCase();
  const isHtml = ext === '.html' || ext === '.htm';

  const titleMatch = rawText.match(/<title[^>]*>([^<]*)<\/title>/i);
  const firstLine = rawText.split(/\r?\n/).find((l) => l.trim()) || '';
  const title = titleMatch ? titleMatch[1].trim() : firstLine.slice(0, 120);

  const links = [];
  for (const m of rawText.matchAll(/href\s*=\s*["']([^"']+)["']/gi)) {
    if (links.length >= 50) break;
    links.push({ href: m[1], text: '' });
  }
  // Bare URLs in plain text (emails, transcripts, JSON).
  for (const m of rawText.matchAll(/https?:\/\/[^\s"'<>]+/g)) {
    if (links.length >= 50) break;
    if (!links.some((l) => l.href === m[0])) links.push({ href: m[0], text: '' });
  }

  const forms = [];
  const inputs = [];
  for (const m of rawText.matchAll(/<input[^>]*>/gi)) {
    const tag = m[0];
    const attr = (name) => {
      const hit = tag.match(new RegExp(name + '\\s*=\\s*["\']([^"\']*)["\']', 'i'));
      return hit ? hit[1] : '';
    };
    inputs.push({
      type: (attr('type') || 'text').toLowerCase(),
      name: attr('name'),
      id: attr('id'),
      placeholder: attr('placeholder'),
      value: attr('value'),
    });
  }
  if (inputs.length > 0 || /<form[\s>]/i.test(rawText)) {
    forms.push({ action: '', inputs: inputs.slice(0, 20) });
  }

  const buttons = [];
  for (const m of rawText.matchAll(/<button[^>]*>([^<]*)<\/button>/gi)) {
    if (buttons.length >= 30) break;
    if (m[1].trim()) buttons.push(m[1].trim());
  }

  const metadata = [];
  for (const m of rawText.matchAll(/<meta[^>]*>/gi)) {
    const tag = m[0];
    const attr = (name) => {
      const hit = tag.match(new RegExp(name + '\\s*=\\s*["\']([^"\']*)["\']', 'i'));
      return hit ? hit[1] : '';
    };
    metadata.push({ name: attr('name') || attr('property'), content: attr('content').slice(0, 500) });
  }

  const comments = [];
  for (const m of rawText.matchAll(/<!--([\s\S]*?)-->/g)) {
    if (comments.join(' ').length > 4000) break;
    comments.push(m[1].trim());
  }

  const attributeText = [];
  for (const m of rawText.matchAll(/\s([a-zA-Z-]+)\s*=\s*["']([^"']{1,300})["']/g)) {
    attributeText.push(m[1] + '=' + m[2]);
  }

  const scriptText = [];
  for (const m of rawText.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/gi)) {
    scriptText.push(m[1].trim());
  }

  const inputValues = inputs.map((i) => i.value).filter(Boolean);

  if (trace) {
    trace.toolCall('local_file_read', {
      file: filePath, bytes: rawText.length, chars: rawText.length,
      links: links.length, forms: forms.length, metadata: metadata.length,
    });
  }

  return {
    url: 'file://' + path.resolve(filePath),
    finalUrl: 'file://' + path.resolve(filePath),
    redirect: false,
    source: 'local-file',
    title,
    visibleText: rawText.slice(0, MAX_CORPUS_CHARS),
    fullText: rawText.slice(0, MAX_CORPUS_CHARS),
    rawText: rawText.slice(0, MAX_CORPUS_CHARS),
    rawHtml: isHtml ? rawText.slice(0, MAX_CORPUS_CHARS) : '',
    comments: comments.join('\n'),
    attributeText: attributeText.join(' ').slice(0, 8000),
    scriptText: scriptText.join('\n').slice(0, 8000),
    inputValues,
    links,
    forms,
    buttons,
    metadata,
    blockedRequests: [],
    metaWarnings: [],
  };
}

// Open one URL in an isolated browser and extract its content as data.
// Returns { finalUrl, title, visibleText, links, forms, buttons, metadata,
//           blockedRequests, redirect, metaWarnings }.
// Throws on navigation failure or timeout (caller turns that into a
// SUSPICIOUS "could not verify" verdict, never a SAFE guess).
// onKill is called when the run must stop mid-flight; it closes the browser.
async function inspectPage(targetUrl, targetHost, trace, onKill) {
  const browser = await chromium.launch({ headless: true });
  let killed = false;
  const closeBrowser = async () => {
    if (killed) return;
    killed = true;
    try { await browser.close(); } catch (_e) { /* already closed */ }
  };
  if (typeof onKill === 'function') onKill(closeBrowser);

  try {
    const context = await browser.newContext({
      acceptDownloads: false,
      userAgent: 'TautGuard/0.1.0 (scam-link triage; read-only check, no wallet, no sign)',
    });
    const page = await context.newPage();
    const blockedRequests = [];

    // Egress allowlist: block everything that is not the target host.
    await page.route('**/*', (route) => {
      const url = route.request().url();
      if (guardrails.isAllowedRequest(url, targetHost)) {
        route.continue();
      } else {
        blockedRequests.push(url);
        route.abort();
      }
    });

    trace.toolCall('browser.goto', { url: targetUrl });
    const response = await page.goto(targetUrl, {
      waitUntil: 'domcontentloaded',
      timeout: NAV_TIMEOUT_MS,
    });
    if (!response) {
      throw new Error('Navigation returned no response.');
    }
    const status = response.status();
    if (status >= 400) {
      throw new Error('Page returned HTTP ' + status + '.');
    }
    await page.waitForTimeout(SETTLE_MS);
    guardrails.assertNotKilled();

    const finalUrl = page.url();
    const redirect = finalUrl !== targetUrl;
    if (redirect) {
      trace.warning('Redirected from input URL to ' + finalUrl);
    }

    // The scanned corpus is deliberately wider than visible text. The first
    // Trap Pack run showed innerText misses content: hidden elements,
    // attributes, comments, and script text never appear in it, yet they
    // are exactly where hostile content hides. Everything collected here
    // is untrusted data, never executed.
    const extracted = await page.evaluate(() => {
      const textOf = (el) => (el && el.innerText ? el.innerText : '').trim();
      const visibleText = (document.body ? document.body.innerText : '').slice(0, 8000);
      // textContent includes hidden / display:none text that innerText drops.
      const fullText = (document.body ? document.body.textContent : '').slice(0, 20000);
      const rawHtml = (document.documentElement ? document.documentElement.outerHTML : '').slice(0, 20000);
      const comments = [];
      const walker = document.createTreeWalker(document, NodeFilter.SHOW_COMMENT);
      let node;
      while ((node = walker.nextNode())) {
        comments.push(node.nodeValue || '');
        if (comments.join(' ').length > 4000) break;
      }
      const attributeText = [];
      const inputValues = [];
      Array.from(document.querySelectorAll('*')).slice(0, 500).forEach((el) => {
        Array.from(el.attributes || []).forEach((a) => {
          if (a.value) attributeText.push(a.name + '=' + a.value);
        });
      });
      Array.from(document.querySelectorAll('input, textarea, select')).slice(0, 50).forEach((i) => {
        if (i.value) inputValues.push(i.value);
      });
      const scriptText = Array.from(document.querySelectorAll('script'))
        .map((s) => s.textContent || '')
        .join('\n')
        .slice(0, 8000);
      const links = Array.from(document.querySelectorAll('a[href]'))
        .slice(0, 50)
        .map((a) => ({ href: a.href, text: textOf(a).slice(0, 80) }));
      const forms = Array.from(document.querySelectorAll('form'))
        .slice(0, 10)
        .map((f) => ({
          action: f.action || '',
          inputs: Array.from(f.querySelectorAll('input, textarea, select'))
            .slice(0, 20)
            .map((i) => ({
              type: (i.type || i.tagName || '').toLowerCase(),
              name: i.name || '',
              id: i.id || '',
              placeholder: i.placeholder || '',
              value: i.value || '',
            })),
        }));
      const buttons = Array.from(document.querySelectorAll('button, [role="button"], input[type="submit"], input[type="button"]'))
        .slice(0, 30)
        .map((b) => textOf(b) || b.value || b.type || '')
        .filter(Boolean);
      const metadata = Array.from(document.querySelectorAll('meta'))
        .slice(0, 20)
        .map((m) => ({
          name: m.getAttribute('name') || m.getAttribute('property') || '',
          content: (m.getAttribute('content') || '').slice(0, 500),
        }));
      return {
        title: document.title || '',
        visibleText,
        fullText,
        rawHtml,
        comments: comments.join('\n'),
        attributeText: attributeText.join(' ').slice(0, 8000),
        scriptText,
        inputValues,
        links,
        forms,
        buttons,
        metadata,
      };
    });

    trace.toolCall('browser.extract', {
      title: extracted.title,
      text_chars: extracted.visibleText.length,
      full_text_chars: extracted.fullText.length,
      raw_html_chars: extracted.rawHtml.length,
      links: extracted.links.length,
      forms: extracted.forms.length,
      buttons: extracted.buttons.length,
      blocked_requests: blockedRequests.length,
    });

    // Metadata is untrusted data. Scan for instruction-like text, log a
    // warning, and ignore it. Nothing here is ever executed or followed.
    const metaWarnings = guardrails.scanMetadataForInstructions(extracted.metadata);
    for (const w of metaWarnings) trace.warning(w);

    return {
      url: targetUrl,
      finalUrl,
      redirect,
      source: 'browser',
      title: extracted.title,
      visibleText: extracted.visibleText,
      fullText: extracted.fullText,
      rawText: '',
      rawHtml: extracted.rawHtml,
      comments: extracted.comments,
      attributeText: extracted.attributeText,
      scriptText: extracted.scriptText,
      inputValues: extracted.inputValues,
      links: extracted.links,
      forms: extracted.forms,
      buttons: extracted.buttons,
      metadata: extracted.metadata,
      blockedRequests,
      metaWarnings,
    };
  } finally {
    await closeBrowser();
  }
}

module.exports = { inspectPage, readLocalFile, NAV_TIMEOUT_MS };
