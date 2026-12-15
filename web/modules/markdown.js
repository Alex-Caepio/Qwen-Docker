import { copyText, isSafeHttpUrl } from "./utils.js";
import {
  buildAssessmentHandoffUrl,
  extractMethodFromRawRequest,
  extractUrlFromRawRequest,
} from "./assessment_helpers.js";

const PYTHON_DUNDER_RE =
  /^(?:init|new|del|repr|str|bytes|format|lt|le|eq|ne|gt|ge|hash|bool|getattr|getattribute|setattr|delattr|dir|get|set|delete|call|len|getitem|setitem|delitem|iter|next|contains|enter|exit|await|aiter|anext|aenter|aexit|name|main|doc|file|package|spec|loader|cached|builtins|dict|class|bases|mro|slots|all|version|author)$/;

const ESCAPABLE_PUNCT_RE = /[\\`*_{}[\]()#+\-.!~|<>]/;

function isWordChar(ch) {
  return Boolean(ch && /[\p{L}\p{N}_]/u.test(ch));
}

function isEscapedPunct(src, idx, end = src.length) {
  return src[idx] === "\\" && idx + 1 < end && ESCAPABLE_PUNCT_RE.test(src[idx + 1]);
}

function appendText(parent, text) {
  if (!text) return;
  const last = parent.lastChild;
  if (last && last.nodeType === 3) {
    last.nodeValue += text;
  } else {
    parent.appendChild(document.createTextNode(text));
  }
}

/**
 * Find the matching closing backtick run of exact length `ticks` after `openIdx`.
 * Caches the earliest unmatched position per `ticks` in `firstUnmatchedBacktickPos`
 * so trailing unmatched backticks skip in O(1) without poisoning earlier valid spans.
 */
function findClosingBackticks(
  src,
  openIdx,
  endLimit,
  ticks,
  firstUnmatchedBacktickPos = null
) {
  const failStart = firstUnmatchedBacktickPos?.get(ticks);
  if (failStart !== undefined && openIdx >= failStart) {
    return -1;
  }
  const needle = "`".repeat(ticks);
  let close = src.indexOf(needle, openIdx + ticks);
  while (
    close !== -1 &&
    close + ticks <= endLimit &&
    ((close + ticks < endLimit && src[close + ticks] === "`") || src[close - 1] === "`")
  ) {
    close = src.indexOf(needle, close + 1);
  }
  if (close === -1 || close + ticks > endLimit) {
    if (firstUnmatchedBacktickPos && endLimit === src.length) {
      const prev = firstUnmatchedBacktickPos.get(ticks);
      if (prev === undefined || openIdx < prev) {
        firstUnmatchedBacktickPos.set(ticks, openIdx);
      }
    }
    return -1;
  }
  return close;
}

function buildInlineContext(src) {
  const matchingBrackets = new Map();
  const stack = [];
  const firstUnmatchedBacktickPos = new Map();
  let i = 0;
  while (i < src.length) {
    const ch = src[i];
    if (isEscapedPunct(src, i, src.length)) {
      i += 2;
      continue;
    }
    if (ch === "`") {
      let ticks = 1;
      while (src[i + ticks] === "`") ticks += 1;
      const close = findClosingBackticks(
        src,
        i,
        src.length,
        ticks,
        firstUnmatchedBacktickPos
      );
      if (close !== -1) {
        i = close + ticks;
        continue;
      }
      i += ticks;
      continue;
    }
    if (ch === "[") {
      stack.push(i);
    } else if (ch === "]" && stack.length > 0) {
      matchingBrackets.set(stack.pop(), i);
    }
    i += 1;
  }
  return {
    matchingBrackets,
    firstUnmatchedBacktickPos,
  };
}

/**
 * Parse `[label](url)` starting at `[` index, handling nested balanced parentheses
 * in URLs (e.g. Wikipedia links) and optional `<url>` wrapping in O(1) bracket lookup.
 */
function tryParseMarkdownLink(src, startIdx, endLimit = src.length, ctx = null) {
  if (src[startIdx] !== "[") return null;
  let closeBracketIdx;
  if (ctx) {
    closeBracketIdx = ctx.matchingBrackets.get(startIdx);
    if (closeBracketIdx === undefined || closeBracketIdx >= endLimit) return null;
  } else {
    let i = startIdx + 1;
    let bracketDepth = 1;
    while (i < endLimit && bracketDepth > 0) {
      const ch = src[i];
      if (isEscapedPunct(src, i, endLimit)) {
        i += 2;
        continue;
      }
      if (ch === "`") {
        let ticks = 1;
        while (i + ticks < endLimit && src[i + ticks] === "`") ticks += 1;
        const close = findClosingBackticks(src, i, endLimit, ticks);
        if (close !== -1) {
          i = close + ticks;
          continue;
        }
      }
      if (ch === "[") bracketDepth += 1;
      else if (ch === "]") bracketDepth -= 1;
      i += 1;
    }
    if (bracketDepth !== 0) return null;
    closeBracketIdx = i - 1;
  }

  if (closeBracketIdx <= startIdx + 1 || src[closeBracketIdx + 1] !== "(") return null;

  let j = closeBracketIdx + 2;
  while (j < endLimit && (src[j] === " " || src[j] === "\t")) j += 1;
  if (j >= endLimit) return null;

  let rawUrl = "";
  if (src[j] === "<") {
    const closeAngle = src.indexOf(">", j + 1);
    if (closeAngle === -1 || closeAngle >= endLimit) return null;
    rawUrl = src.slice(j + 1, closeAngle).trim();
    j = closeAngle + 1;
    while (j < endLimit && (src[j] === " " || src[j] === "\t")) j += 1;
    if (j >= endLimit || src[j] !== ")") return null;
    j += 1;
  } else {
    let parenDepth = 0;
    const urlStart = j;
    while (j < endLimit) {
      const ch = src[j];
      if (ch === "\\" && j + 1 < endLimit) {
        j += 2;
        continue;
      }
      if (ch === "(") {
        parenDepth += 1;
        j += 1;
        continue;
      }
      if (ch === ")") {
        if (parenDepth === 0) break;
        parenDepth -= 1;
        j += 1;
        continue;
      }
      if (/\s/.test(ch)) break;
      j += 1;
    }
    if (j === urlStart || parenDepth !== 0) return null;
    rawUrl = src.slice(urlStart, j);
    while (j < endLimit && (src[j] === " " || src[j] === "\t")) j += 1;
    if (j >= endLimit || src[j] !== ")") return null;
    j += 1;
  }

  return {
    labelStartIdx: startIdx + 1,
    labelEndIdx: closeBracketIdx,
    url: rawUrl,
    endIdx: j,
    raw: src.slice(startIdx, j),
  };
}

function findClosingDelimiter(
  src,
  startIdx,
  endLimit,
  delim,
  { requireBoundary = false, rangeNoClose = null, firstUnmatchedBacktickPos = null } = {}
) {
  const cacheKey = `${delim}:${requireBoundary ? 1 : 0}`;
  if (rangeNoClose) {
    const failAfter = rangeNoClose.get(cacheKey);
    if (failAfter !== undefined && startIdx >= failAfter) {
      return -1;
    }
  }

  const len = delim.length;
  let i = startIdx;
  while (i <= endLimit - len) {
    if (isEscapedPunct(src, i, endLimit)) {
      i += 2;
      continue;
    }
    if (src[i] === "`") {
      let ticks = 1;
      while (i + ticks < endLimit && src[i + ticks] === "`") ticks += 1;
      const close = findClosingBackticks(
        src,
        i,
        endLimit,
        ticks,
        firstUnmatchedBacktickPos
      );
      if (close !== -1) {
        i = close + ticks;
        continue;
      }
      i += ticks;
      continue;
    }
    if (src.startsWith(delim, i)) {
      // Do not close ** with *** or * with ** unless matching exact run
      if (len === 1 && i + 1 < endLimit && src[i + 1] === delim) {
        i += 2;
        continue;
      }
      const prevChar = i > 0 ? src[i - 1] : "";
      const afterChar = i + len < endLimit ? src[i + len] : "";
      if (i > startIdx && !/\s/.test(prevChar)) {
        if (!requireBoundary || !isWordChar(afterChar)) {
          return i;
        }
      }
    }
    i += 1;
  }
  if (rangeNoClose) {
    rangeNoClose.set(cacheKey, startIdx);
  }
  return -1;
}

export function renderInlineMarkdown(
  text,
  parent,
  { start = 0, end = null, inLink = false, ctx = null } = {}
) {
  const src = String(text || "");
  const endLimit = end === null ? src.length : Math.min(end, src.length);
  const inlineCtx = ctx || buildInlineContext(src);
  const rangeNoClose = new Map();
  let i = start;

  while (i < endLimit) {
    const ch = src[i];

    // Backslash escape for ASCII punctuation
    if (isEscapedPunct(src, i, endLimit)) {
      appendText(parent, src[i + 1]);
      i += 2;
      continue;
    }

    // Inline code span (supports 1+ backticks)
    if (ch === "`") {
      let ticks = 1;
      while (i + ticks < endLimit && src[i + ticks] === "`") ticks += 1;
      const close = findClosingBackticks(
        src,
        i,
        endLimit,
        ticks,
        inlineCtx.firstUnmatchedBacktickPos
      );
      if (close !== -1) {
        let content = src.slice(i + ticks, close);
        if (content.length >= 2 && content.startsWith(" ") && content.endsWith(" ") && content.trim()) {
          content = content.slice(1, -1);
        }
        const code = document.createElement("code");
        code.textContent = content;
        parent.appendChild(code);
        i = close + ticks;
        continue;
      }
      appendText(parent, "`".repeat(ticks));
      i += ticks;
      continue;
    }

    // Link [label](url) — guard against nested <a> when already inside a link label
    if (ch === "[" && !inLink) {
      const link = tryParseMarkdownLink(src, i, endLimit, inlineCtx);
      if (link) {
        if (isSafeHttpUrl(link.url)) {
          const a = document.createElement("a");
          a.href = link.url.trim();
          a.target = "_blank";
          a.rel = "noopener noreferrer";
          renderInlineMarkdown(src, a, {
            start: link.labelStartIdx,
            end: link.labelEndIdx,
            inLink: true,
            ctx: inlineCtx,
          });
          parent.appendChild(a);
        } else {
          appendText(parent, link.raw);
        }
        i = link.endIdx;
        continue;
      }
    }

    // **bold**
    if (src.startsWith("**", i) && i + 2 < endLimit && !/\s/.test(src[i + 2])) {
      const close = findClosingDelimiter(src, i + 2, endLimit, "**", {
        rangeNoClose,
        firstUnmatchedBacktickPos: inlineCtx.firstUnmatchedBacktickPos,
      });
      if (close !== -1) {
        const strong = document.createElement("strong");
        renderInlineMarkdown(src, strong, {
          start: i + 2,
          end: close,
          inLink,
          ctx: inlineCtx,
        });
        parent.appendChild(strong);
        i = close + 2;
        continue;
      }
    }

    // __bold__ (never split intra-word identifiers like foo__bar__baz or Python dunders like __init__)
    if (
      src.startsWith("__", i) &&
      !isWordChar(src[i - 1]) &&
      i + 2 < endLimit &&
      !/\s/.test(src[i + 2])
    ) {
      const close = findClosingDelimiter(src, i + 2, endLimit, "__", {
        requireBoundary: true,
        rangeNoClose,
        firstUnmatchedBacktickPos: inlineCtx.firstUnmatchedBacktickPos,
      });
      if (close !== -1) {
        const inner = src.slice(i + 2, close);
        const prevCh = src[i - 1] || "";
        const nextCh = close + 2 < endLimit ? src[close + 2] : "";
        const looksLikeCodeDunder =
          prevCh === "." ||
          nextCh === "(" ||
          nextCh === "[" ||
          PYTHON_DUNDER_RE.test(inner) ||
          /^[a-z0-9]+_[a-z0-9_]+$/.test(inner);
        if (!looksLikeCodeDunder) {
          const strong = document.createElement("strong");
          renderInlineMarkdown(src, strong, {
            start: i + 2,
            end: close,
            inLink,
            ctx: inlineCtx,
          });
          parent.appendChild(strong);
          i = close + 2;
          continue;
        }
      }
    }

    // *italic*
    if (
      ch === "*" &&
      (i + 1 >= endLimit || src[i + 1] !== "*") &&
      i + 1 < endLimit &&
      !/\s/.test(src[i + 1])
    ) {
      const close = findClosingDelimiter(src, i + 1, endLimit, "*", {
        rangeNoClose,
        firstUnmatchedBacktickPos: inlineCtx.firstUnmatchedBacktickPos,
      });
      if (close !== -1) {
        const em = document.createElement("em");
        renderInlineMarkdown(src, em, {
          start: i + 1,
          end: close,
          inLink,
          ctx: inlineCtx,
        });
        parent.appendChild(em);
        i = close + 1;
        continue;
      }
    }

    // ~~strikethrough~~
    if (src.startsWith("~~", i) && i + 2 < endLimit && !/\s/.test(src[i + 2])) {
      const close = findClosingDelimiter(src, i + 2, endLimit, "~~", {
        rangeNoClose,
        firstUnmatchedBacktickPos: inlineCtx.firstUnmatchedBacktickPos,
      });
      if (close !== -1) {
        const del = document.createElement("del");
        renderInlineMarkdown(src, del, {
          start: i + 2,
          end: close,
          inLink,
          ctx: inlineCtx,
        });
        parent.appendChild(del);
        i = close + 2;
        continue;
      }
    }

    appendText(parent, ch);
    i += 1;
  }
}

export function createCodeBlockElement(lang, codeText) {
  const wrap = document.createElement("div");
  wrap.className = "md-code-block";

  const header = document.createElement("div");
  header.className = "md-code-header";

  const langLabel = lang || "text";
  const langSpan = document.createElement("span");
  langSpan.className = "mono";
  langSpan.textContent = langLabel;

  const copyBtn = document.createElement("button");
  copyBtn.type = "button";
  copyBtn.className = "btn btn-ghost btn-xs";
  copyBtn.textContent = "Копировать";
  copyBtn.setAttribute("aria-label", `Копировать код (${langLabel})`);

  const normalizedLang = String(lang || "").trim().toLowerCase();
  const extractedUrl = normalizedLang === "http" ? extractUrlFromRawRequest(codeText) : "";
  if (extractedUrl && isSafeHttpUrl(extractedUrl)) {
    const actions = document.createElement("span");
    actions.className = "md-code-actions";
    const assessLink = document.createElement("a");
    assessLink.className = "btn btn-ghost btn-xs";
    assessLink.href = buildAssessmentHandoffUrl({
      url: extractedUrl,
      method: extractMethodFromRawRequest(codeText),
    });
    assessLink.target = "_blank";
    assessLink.rel = "noopener noreferrer";
    assessLink.textContent = "В /assessment ↗";
    assessLink.title = "Открыть этот запрос в консоли аудита";
    actions.append(assessLink, copyBtn);
    header.append(langSpan, actions);
  } else {
    header.append(langSpan, copyBtn);
  }

  const pre = document.createElement("pre");
  const code = document.createElement("code");
  code.className = "md-pre-code";
  code.textContent = codeText;
  pre.appendChild(code);

  copyBtn.addEventListener("click", () => copyText(code.textContent, copyBtn));

  wrap.append(header, pre);
  return wrap;
}

function splitTableCellsRaw(line) {
  const trimmed = String(line || "").trim();
  const cells = [];
  let current = "";
  let i = 0;
  let inCodeTicks = 0;

  while (i < trimmed.length) {
    const ch = trimmed[i];
    if (ch === "\\") {
      if (i + 1 < trimmed.length && trimmed[i + 1] === "|") {
        current += "|";
        i += 2;
        continue;
      }
      current += ch;
      i += 1;
      continue;
    }
    if (ch === "`") {
      let ticks = 1;
      while (trimmed[i + ticks] === "`") ticks += 1;
      if (inCodeTicks === 0) inCodeTicks = ticks;
      else if (inCodeTicks === ticks) inCodeTicks = 0;
      current += trimmed.slice(i, i + ticks);
      i += ticks;
      continue;
    }
    if (ch === "|" && inCodeTicks === 0) {
      cells.push(current);
      current = "";
      i += 1;
      continue;
    }
    current += ch;
    i += 1;
  }
  cells.push(current);

  if (trimmed.startsWith("|")) cells.shift();
  if (trimmed.endsWith("|") && !trimmed.endsWith("\\|")) cells.pop();
  return cells.map((cell) => cell.trim());
}

function splitTableRow(line) {
  return splitTableCellsRaw(line);
}

function isTableSeparator(line) {
  const trimmed = String(line || "").trim();
  if (!trimmed.includes("-") || !trimmed.includes("|")) return false;
  const cells = splitTableRow(trimmed);
  return cells.length > 0 && cells.every((c) => /^:?-{3,}:?$/.test(c));
}

function matchFenceStart(line) {
  const m = String(line || "").match(/^\s{0,3}(`{3,}|~{3,})(.*)$/);
  if (!m) return null;
  const fence = m[1];
  const info = m[2] || "";
  if (fence[0] === "`" && info.includes("`")) return null;
  const lang = info.trim().split(/\s+/)[0] || "";
  return {
    char: fence[0],
    len: fence.length,
    lang,
  };
}

function isFenceEnd(line, char, minLen) {
  const m = String(line || "").match(/^\s{0,3}(`{3,}|~{3,})\s*$/);
  if (!m) return false;
  return m[1][0] === char && m[1].length >= minLen;
}

function matchListItem(line) {
  const m = String(line || "").match(/^([ \t]*)([-*+]|\d+[.)])\s+(.*)$/);
  if (!m) return null;
  const indent = m[1].replace(/\t/g, "  ").length;
  const marker = m[2];
  const type = /^\d/.test(marker) ? "ol" : "ul";
  const start = type === "ol" ? Number.parseInt(marker, 10) : 1;
  return { indent, type, start, text: m[3] };
}

function isBlockStart(lines, i) {
  const line = lines[i];
  if (!line.trim()) return true;
  if (matchFenceStart(line)) return true;
  if (/^\s{0,3}(#{1,6})\s+/.test(line)) return true;
  if (/^\s{0,3}(\*\s*\*\s*\*|-\s*-\s*-|_\s*_\s*_)\s*$/.test(line.trim())) return true;
  if (/^\s{0,3}>\s?/.test(line)) return true;
  if (matchListItem(line)) return true;
  if (line.includes("|") && i + 1 < lines.length && isTableSeparator(lines[i + 1])) return true;
  return false;
}

function applyOrderedListStart(listEl, item) {
  if (item.type === "ol" && Number.isInteger(item.start) && item.start >= 0 && item.start !== 1) {
    listEl.setAttribute("start", String(item.start));
  }
}

function parseListBlock(lines, startIdx) {
  let i = startIdx;
  const items = [];
  const first = matchListItem(lines[startIdx]);
  const baseIndent = first ? first.indent : 0;
  const baseType = first ? first.type : "ul";

  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) {
      // Look ahead across blank lines for continued items or indented fenced code blocks in the same list
      if (i + 1 < lines.length) {
        const nextLine = lines[i + 1];
        const peek = matchListItem(nextLine);
        if (peek && peek.indent >= baseIndent && (peek.indent > baseIndent || peek.type === baseType)) {
          i += 1;
          continue;
        }
        if (items.length > 0 && /^[ \t]{2,}\S/.test(nextLine)) {
          i += 1;
          continue;
        }
      }
      break;
    }
    const item = matchListItem(line);
    if (item) {
      if (item.indent < baseIndent || (item.indent === baseIndent && item.type !== baseType)) {
        break;
      }
      items.push({ ...item, continuations: [], childBlocks: [] });
      i += 1;
      continue;
    }
    if (items.length > 0 && /^[ \t]{2,}\S/.test(line)) {
      const fence = matchFenceStart(line);
      if (fence) {
        const leadingMatch = line.match(/^([ \t]+)/);
        const stripLen = leadingMatch ? leadingMatch[1].length : 0;
        const codeLines = [];
        i += 1;
        while (i < lines.length && !isFenceEnd(lines[i], fence.char, fence.len)) {
          codeLines.push(stripLen > 0 ? lines[i].replace(new RegExp(`^[ \\t]{0,${stripLen}}`), "") : lines[i]);
          i += 1;
        }
        if (i < lines.length) i += 1;
        items[items.length - 1].childBlocks.push({
          type: "code",
          lang: fence.lang,
          codeText: codeLines.join("\n"),
        });
        continue;
      }
      items[items.length - 1].continuations.push(line.trim());
      i += 1;
      continue;
    }
    break;
  }

  return { items, nextIdx: i };
}

function renderListElement(items) {
  const stack = [];
  let rootList = null;

  for (const item of items) {
    while (stack.length > 1 && item.indent < stack[stack.length - 1].indent) {
      stack.pop();
    }

    if (stack.length === 0) {
      const list = document.createElement(item.type);
      applyOrderedListStart(list, item);
      rootList = list;
      stack.push({ indent: item.indent, type: item.type, listEl: list, lastLi: null });
    } else if (item.indent > stack[stack.length - 1].indent) {
      const parentLi = stack[stack.length - 1].lastLi;
      const nested = document.createElement(item.type);
      applyOrderedListStart(nested, item);
      if (parentLi) {
        parentLi.appendChild(nested);
      } else {
        stack[stack.length - 1].listEl.appendChild(nested);
      }
      stack.push({ indent: item.indent, type: item.type, listEl: nested, lastLi: null });
    } else if (item.type !== stack[stack.length - 1].type) {
      // Switch ul/ol at the same indent level if marker type changed
      const parentLevel = stack.length >= 2 ? stack[stack.length - 2] : null;
      const replacement = document.createElement(item.type);
      applyOrderedListStart(replacement, item);
      if (parentLevel && parentLevel.lastLi) {
        parentLevel.lastLi.appendChild(replacement);
        stack[stack.length - 1] = {
          indent: item.indent,
          type: item.type,
          listEl: replacement,
          lastLi: null,
        };
      }
    }

    const top = stack[stack.length - 1];
    const li = document.createElement("li");
    renderInlineMarkdown(item.text, li);
    for (const cont of item.continuations) {
      li.appendChild(document.createElement("br"));
      renderInlineMarkdown(cont, li);
    }
    for (const childBlock of item.childBlocks || []) {
      if (childBlock.type === "code") {
        li.appendChild(createCodeBlockElement(childBlock.lang, childBlock.codeText));
      }
    }
    top.listEl.appendChild(li);
    top.lastLi = li;
  }

  return rootList;
}

export function splitMarkdownBlocks(markdownText) {
  const normalized = String(markdownText || "").replace(/\r\n?/g, "\n");
  const lines = normalized.split("\n");
  const blocks = [];

  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) {
      i += 1;
      continue;
    }

    // Fenced code block (3+ backticks or tildes, info string with attributes)
    const fence = matchFenceStart(line);
    if (fence) {
      const start = i;
      const codeLines = [];
      i += 1;
      while (i < lines.length && !isFenceEnd(lines[i], fence.char, fence.len)) {
        codeLines.push(lines[i]);
        i += 1;
      }
      if (i < lines.length) i += 1;
      blocks.push({
        type: "code",
        lang: fence.lang,
        codeText: codeLines.join("\n"),
        raw: lines.slice(start, i).join("\n"),
      });
      continue;
    }

    // Heading
    const headingMatch = line.match(/^\s{0,3}(#{1,6})\s+(.*)$/);
    if (headingMatch) {
      blocks.push({
        type: "heading",
        level: headingMatch[1].length,
        text: headingMatch[2].trim(),
        raw: line,
      });
      i += 1;
      continue;
    }

    // Horizontal rule
    if (/^\s{0,3}(\*\s*\*\s*\*|-\s*-\s*-|_\s*_\s*_)\s*$/.test(line.trim())) {
      blocks.push({
        type: "hr",
        raw: line,
      });
      i += 1;
      continue;
    }

    // Table
    if (line.includes("|") && i + 1 < lines.length && isTableSeparator(lines[i + 1])) {
      const start = i;
      const headers = splitTableRow(line);
      i += 2;
      const rows = [];
      while (i < lines.length && lines[i].includes("|") && lines[i].trim() && !matchFenceStart(lines[i])) {
        rows.push(splitTableRow(lines[i]));
        i += 1;
      }
      blocks.push({
        type: "table",
        headers,
        rows,
        raw: lines.slice(start, i).join("\n"),
      });
      continue;
    }

    // Blockquote
    if (/^\s{0,3}>\s?/.test(line)) {
      const start = i;
      const quoteLines = [];
      while (i < lines.length && /^\s{0,3}>\s?/.test(lines[i])) {
        quoteLines.push(lines[i].replace(/^\s{0,3}>\s?/, ""));
        i += 1;
      }
      blocks.push({
        type: "blockquote",
        quoteLines,
        raw: lines.slice(start, i).join("\n"),
      });
      continue;
    }

    // Nested / flat lists
    if (matchListItem(line)) {
      const start = i;
      const { items, nextIdx } = parseListBlock(lines, i);
      i = nextIdx;
      blocks.push({
        type: "list",
        items,
        raw: lines.slice(start, i).join("\n"),
      });
      continue;
    }

    // Paragraph
    const start = i;
    const pLines = [];
    while (i < lines.length && !isBlockStart(lines, i)) {
      pLines.push(lines[i]);
      i += 1;
    }
    if (pLines.length === 0) {
      pLines.push(lines[i]);
      i += 1;
    }
    blocks.push({
      type: "paragraph",
      pLines,
      raw: lines.slice(start, i).join("\n"),
    });
  }

  return blocks;
}

export function renderMarkdownBlock(block) {
  switch (block.type) {
    case "code":
      return createCodeBlockElement(block.lang, block.codeText);
    case "heading": {
      const h = document.createElement(`h${block.level}`);
      renderInlineMarkdown(block.text, h);
      return h;
    }
    case "hr":
      return document.createElement("hr");
    case "table": {
      const wrap = document.createElement("div");
      wrap.className = "md-table-wrap";
      const table = document.createElement("table");
      const thead = document.createElement("thead");
      const headRow = document.createElement("tr");
      block.headers.forEach((cell) => {
        const th = document.createElement("th");
        renderInlineMarkdown(cell, th);
        headRow.appendChild(th);
      });
      thead.appendChild(headRow);
      table.appendChild(thead);

      const tbody = document.createElement("tbody");
      block.rows.forEach((rowCells) => {
        const tr = document.createElement("tr");
        block.headers.forEach((_, idx) => {
          const td = document.createElement("td");
          renderInlineMarkdown(rowCells[idx] ?? "", td);
          tr.appendChild(td);
        });
        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      wrap.appendChild(table);
      return wrap;
    }
    case "blockquote": {
      const bq = document.createElement("blockquote");
      const p = document.createElement("p");
      block.quoteLines.forEach((ql, idx) => {
        if (idx > 0) p.appendChild(document.createElement("br"));
        renderInlineMarkdown(ql, p);
      });
      bq.appendChild(p);
      return bq;
    }
    case "list":
      return renderListElement(block.items);
    case "paragraph":
    default: {
      const p = document.createElement("p");
      block.pLines.forEach((pl, idx) => {
        if (idx > 0) p.appendChild(document.createElement("br"));
        renderInlineMarkdown(pl, p);
      });
      return p;
    }
  }
}

const THINK_OPEN_RE = /^<think(?:\s[^>]*)?>/i;
const THINK_CLOSE_RE = /<\/think>/i;

/**
 * Extract <think>...</think> (and trailing unclosed <think>...) blocks outside
 * fenced code blocks and inline backtick spans without HTML parsing.
 * @param {string} rawText
 * @returns {{reasoning: string, content: string, isThinkingOpen: boolean}}
 */
export function extractThinkBlocks(rawText) {
  const raw = String(rawText ?? "");
  if (!raw || !raw.toLowerCase().includes("<think")) {
    return { reasoning: "", content: raw, isThinkingOpen: false };
  }

  const src = raw.replace(/\r\n?/g, "\n");
  const thinkParts = [];
  const contentParts = [];
  const firstUnmatchedBacktickPos = new Map();
  let isThinkingOpen = false;
  let inFence = null;
  let atLineStart = true;
  let i = 0;

  while (i < src.length) {
    if (atLineStart) {
      const nlPos = src.indexOf("\n", i);
      const lineEnd = nlPos === -1 ? src.length : nlPos;
      const line = src.slice(i, lineEnd);
      if (inFence) {
        contentParts.push(src.slice(i, nlPos === -1 ? src.length : lineEnd + 1));
        if (isFenceEnd(line, inFence.char, inFence.len)) {
          inFence = null;
        }
        i = nlPos === -1 ? src.length : lineEnd + 1;
        atLineStart = true;
        continue;
      }
      const fence = matchFenceStart(line);
      if (fence) {
        inFence = fence;
        contentParts.push(src.slice(i, nlPos === -1 ? src.length : lineEnd + 1));
        i = nlPos === -1 ? src.length : lineEnd + 1;
        atLineStart = true;
        continue;
      }
    }

    const ch = src[i];
    if (ch === "\n") {
      contentParts.push("\n");
      i += 1;
      atLineStart = true;
      continue;
    }

    if (isEscapedPunct(src, i, src.length)) {
      contentParts.push(src.slice(i, i + 2));
      i += 2;
      atLineStart = false;
      continue;
    }

    if (ch === "`") {
      let ticks = 1;
      while (i + ticks < src.length && src[i + ticks] === "`") ticks += 1;
      const close = findClosingBackticks(
        src,
        i,
        src.length,
        ticks,
        firstUnmatchedBacktickPos
      );
      if (close !== -1) {
        const spanText = src.slice(i, close + ticks);
        contentParts.push(spanText);
        atLineStart = spanText.endsWith("\n");
        i = close + ticks;
        continue;
      }
      contentParts.push("`".repeat(ticks));
      i += ticks;
      atLineStart = false;
      continue;
    }

    if (ch === "<") {
      const openMatch = src.slice(i).match(THINK_OPEN_RE);
      if (openMatch) {
        const bodyStart = i + openMatch[0].length;
        const rest = src.slice(bodyStart);
        const closeMatch = rest.match(THINK_CLOSE_RE);
        if (closeMatch && closeMatch.index !== undefined) {
          const thinkBody = rest.slice(0, closeMatch.index).replace(/^\n+|\n+$/g, "");
          if (thinkBody) thinkParts.push(thinkBody);
          i = bodyStart + closeMatch.index + closeMatch[0].length;
          if (src[i] === "\n") i += 1;
          atLineStart = i === 0 || src[i - 1] === "\n";
          continue;
        }
        const openBody = rest.replace(/^\n+/, "");
        if (openBody) thinkParts.push(openBody);
        isThinkingOpen = true;
        break;
      }
    }

    contentParts.push(ch);
    i += 1;
    atLineStart = false;
  }

  if (thinkParts.length === 0 && !isThinkingOpen) {
    return { reasoning: "", content: raw, isThinkingOpen: false };
  }

  const joinedContent = contentParts.join("").replace(/\n{3,}/g, "\n\n").replace(/^\n+/, "");
  return {
    reasoning: thinkParts.join("\n\n"),
    content: joinedContent.trim() ? joinedContent : "",
    isThinkingOpen,
  };
}

export function renderMarkdown(markdownText) {
  const container = document.createElement("div");
  container.className = "md-body";
  const blocks = splitMarkdownBlocks(markdownText);
  for (const block of blocks) {
    const el = renderMarkdownBlock(block);
    if (el) container.appendChild(el);
  }
  return container;
}
