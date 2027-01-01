#!/usr/bin/env node
/* SPDX-License-Identifier: LGPL-2.1-or-later */

import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import gettextParser from "gettext-parser";
import ts from "typescript";

const ROOT = process.cwd();
const PO_DIR = path.join(ROOT, "po");
const POT_FILE = path.join(PO_DIR, "security.pot");

const EXCLUDED_PKG_LIB_FILES = new Set([
    "pkg/lib/cockpit-po-plugin.js",
    "pkg/lib/cockpit-remove-rhicons-plugin.js",
    "pkg/lib/esbuild-cleanup-plugin.js",
    "pkg/lib/esbuild-compress-plugin.js",
]);

function walkFiles(relDir, predicate) {
    const absDir = path.join(ROOT, relDir);
    if (!fs.existsSync(absDir))
        return [];

    const results = [];
    for (const entry of fs.readdirSync(absDir, { withFileTypes: true })) {
        const relPath = path.posix.join(relDir, entry.name);
        if (entry.isDirectory()) {
            results.push(...walkFiles(relPath, predicate));
        } else if (predicate(relPath)) {
            results.push(relPath);
        }
    }
    return results.sort();
}

function getStringLiteral(node) {
    if (!node)
        return null;
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node))
        return node.text;
    if (ts.isParenthesizedExpression(node))
        return getStringLiteral(node.expression);
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
        const left = getStringLiteral(node.left);
        const right = getStringLiteral(node.right);
        if (left !== null && right !== null)
            return left + right;
    }
    return null;
}

function getCalleeName(expr) {
    if (ts.isIdentifier(expr))
        return expr.text;
    if (ts.isPropertyAccessExpression(expr)) {
        const obj = getCalleeName(expr.expression);
        return obj ? `${obj}.${expr.name.text}` : expr.name.text;
    }
    return null;
}

function getScriptKind(relPath) {
    if (relPath.endsWith(".tsx"))
        return ts.ScriptKind.TSX;
    if (relPath.endsWith(".ts"))
        return ts.ScriptKind.TS;
    if (relPath.endsWith(".jsx"))
        return ts.ScriptKind.JSX;
    return ts.ScriptKind.JS;
}

function addMessage(catalog, { msgctxt = "", msgid, msgid_plural, reference }) {
    if (!msgid)
        return;
    const key = `${msgctxt}\u0004${msgid}`;
    let entry = catalog.get(key);
    if (!entry) {
        entry = {
            msgctxt,
            msgid,
            msgid_plural: msgid_plural || undefined,
            references: new Set(),
        };
        catalog.set(key, entry);
    }
    if (msgid_plural && !entry.msgid_plural)
        entry.msgid_plural = msgid_plural;
    if (reference)
        entry.references.add(reference);
}

function extractFromSourceFile(relPath, catalog) {
    const content = fs.readFileSync(path.join(ROOT, relPath), "utf8");
    const sourceFile = ts.createSourceFile(
        relPath,
        content,
        ts.ScriptTarget.Latest,
        true,
        getScriptKind(relPath)
    );

    function visit(node) {
        if (ts.isCallExpression(node)) {
            const callee = getCalleeName(node.expression);
            const args = node.arguments;
            const line = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;
            const reference = `${relPath}:${line}`;

            if (callee === "_" || callee === "gettext" || callee === "cockpit.gettext") {
                if (args.length === 1) {
                    const msgid = getStringLiteral(args[0]);
                    if (msgid !== null)
                        addMessage(catalog, { msgid, reference });
                } else if (args.length === 2) {
                    const msgctxt = getStringLiteral(args[0]);
                    const msgid = getStringLiteral(args[1]);
                    if (msgctxt !== null && msgid !== null)
                        addMessage(catalog, { msgctxt, msgid, reference });
                }
            } else if (callee === "N_") {
                if (args.length >= 1) {
                    const msgid = getStringLiteral(args[0]);
                    if (msgid !== null)
                        addMessage(catalog, { msgid, reference });
                }
            } else if (callee === "C_" || callee === "NC_") {
                if (args.length >= 2) {
                    const msgctxt = getStringLiteral(args[0]);
                    const msgid = getStringLiteral(args[1]);
                    if (msgctxt !== null && msgid !== null)
                        addMessage(catalog, { msgctxt, msgid, reference });
                }
            } else if (callee === "ngettext" || callee === "cockpit.ngettext") {
                if (args.length === 3) {
                    const msgid = getStringLiteral(args[0]);
                    const msgid_plural = getStringLiteral(args[1]);
                    if (msgid !== null && msgid_plural !== null)
                        addMessage(catalog, { msgid, msgid_plural, reference });
                } else if (args.length === 4) {
                    const msgctxt = getStringLiteral(args[0]);
                    const msgid = getStringLiteral(args[1]);
                    const msgid_plural = getStringLiteral(args[2]);
                    if (msgctxt !== null && msgid !== null && msgid_plural !== null)
                        addMessage(catalog, { msgctxt, msgid, msgid_plural, reference });
                }
            }
        }
        ts.forEachChild(node, visit);
    }

    visit(sourceFile);
}

function extractFromHtmlFile(relPath, catalog) {
    const content = fs.readFileSync(path.join(ROOT, relPath), "utf8");
    // Match upstream Cockpit html2po behavior: find opening tags with `translate` or `translate="yes"`
    // and capture their immediate text data.
    const tokenPattern = /<([a-zA-Z0-9-]+)((?:\s+[^<>]*?)?)>([^<]*)/g;
    let match;
    while ((match = tokenPattern.exec(content)) !== null) {
        const attrs = match[2];
        const translateMatch = attrs.match(/\btranslate(?:\s*=\s*(?:"([^"]*)"|'([^']*)'))?(?=\s|$)/);
        if (!translateMatch)
            continue;
        const translateValue = translateMatch[1] ?? translateMatch[2];
        if (translateValue !== undefined && !translateValue.split(/\s+/).includes("yes"))
            continue;

        const ctxMatch = attrs.match(/\b(?:translate-context|context)\s*=\s*(?:"([^"]*)"|'([^']*)')/);
        const msgctxt = ctxMatch ? (ctxMatch[1] ?? ctxMatch[2] ?? "") : "";
        const text = match[3].trim();
        if (!text)
            continue;

        const line = content.slice(0, match.index).split(/\r?\n/).length;
        addMessage(catalog, { msgctxt, msgid: text, reference: `${relPath}:${line}` });
    }
}

function extractFromManifest(relPath, catalog) {
    const fullPath = path.join(ROOT, relPath);
    if (!fs.existsSync(fullPath))
        return;

    const manifest = JSON.parse(fs.readFileSync(fullPath, "utf8"));
    const reference = `${relPath}:0`;

    const visitMenuSection = section => {
        if (!section || typeof section !== "object")
            return;
        for (const entry of Object.values(section)) {
            if (!entry || typeof entry !== "object")
                continue;
            if (typeof entry.label === "string")
                addMessage(catalog, { msgid: entry.label, reference });
            if (Array.isArray(entry.keywords)) {
                for (const kw of entry.keywords) {
                    if (Array.isArray(kw?.matches)) {
                        for (const item of kw.matches) {
                            if (typeof item === "string")
                                addMessage(catalog, { msgid: item, reference });
                        }
                    }
                }
            }
            if (Array.isArray(entry.docs)) {
                for (const doc of entry.docs) {
                    if (typeof doc?.label === "string")
                        addMessage(catalog, { msgid: doc.label, reference });
                }
            }
        }
    };

    visitMenuSection(manifest.menu);
    visitMenuSection(manifest.tools);
    if (Array.isArray(manifest.bridges)) {
        for (const bridge of manifest.bridges) {
            if (typeof bridge?.label === "string")
                addMessage(catalog, { msgid: bridge.label, reference });
        }
    }
}

export function extractMessages() {
    const catalog = new Map();

    // Match upstream Cockpit extraction order: manifest, HTML, src/, pkg/lib/
    extractFromManifest("src/manifest.json", catalog);

    for (const htmlFile of walkFiles("src", rel => rel.endsWith(".html")))
        extractFromHtmlFile(htmlFile, catalog);

    for (const srcFile of walkFiles("src", rel => /\.(ts|tsx|js|jsx)$/.test(rel) && !rel.endsWith(".d.ts")))
        extractFromSourceFile(srcFile, catalog);

    for (const libFile of walkFiles(
        "pkg/lib",
        rel => /\.(ts|tsx|js|jsx)$/.test(rel) && !rel.endsWith(".d.ts") && !EXCLUDED_PKG_LIB_FILES.has(rel)
    ))
        extractFromSourceFile(libFile, catalog);

    return catalog;
}

function getPluralCount(pluralForms) {
    const match = String(pluralForms || "").match(/nplurals\s*=\s*(\d+)/);
    return match ? Math.max(1, Number(match[1])) : 2;
}

function buildPoObject({ headers, catalog, existingTranslations = null }) {
    const nplurals = getPluralCount(headers["Plural-Forms"]);
    const translations = {
        "": {
            "": {
                msgid: "",
                msgstr: [
                    Object.entries(headers)
                        .map(([k, v]) => `${k}: ${v}`)
                        .join("\n") + "\n",
                ],
            },
        },
    };

    for (const entry of catalog.values()) {
        const ctx = entry.msgctxt || "";
        if (!translations[ctx])
            translations[ctx] = {};

        const existing = existingTranslations?.[ctx]?.[entry.msgid];
        const refs = [...entry.references].sort().join("\n");
        const comments = { reference: refs };
        if (existing?.comments?.translator)
            comments.translator = existing.comments.translator;
        if (existing?.comments?.flag)
            comments.flag = existing.comments.flag;

        let msgstr;
        if (existing?.msgstr?.length) {
            if (entry.msgid_plural) {
                msgstr = Array.from({ length: nplurals }, (_, i) => existing.msgstr[i] ?? "");
            } else {
                msgstr = [existing.msgstr[0] ?? ""];
            }
        } else {
            msgstr = entry.msgid_plural ? Array.from({ length: nplurals }, () => "") : [""];
        }

        translations[ctx][entry.msgid] = {
            msgctxt: ctx || undefined,
            msgid: entry.msgid,
            msgid_plural: entry.msgid_plural,
            msgstr,
            comments,
        };
    }

    return {
        charset: "utf-8",
        headers,
        translations,
    };
}

function compilePoText(poObj, headerComment = "") {
    const body = gettextParser.po.compile(poObj, { foldLength: 0 }).toString("utf8");
    const prefix = headerComment ? `${headerComment.trimEnd()}\n` : "";
    return `${prefix}${body.trimEnd()}\n`;
}

function extractHeaderComment(raw) {
    const lines = raw.split(/\r?\n/);
    const commentLines = [];
    for (const line of lines) {
        if (line.startsWith("#"))
            commentLines.push(line);
        else
            break;
    }
    return commentLines.join("\n");
}

function getPoFiles() {
    if (!fs.existsSync(PO_DIR))
        return [];
    return fs.readdirSync(PO_DIR)
        .filter(name => name.endsWith(".po"))
        .sort()
        .map(name => path.join(PO_DIR, name));
}

function compileTemplate(catalog) {
    const potHeaders = {
        "Project-Id-Version": "cockpit-security",
        "MIME-Version": "1.0",
        "Content-Type": "text/plain; charset=UTF-8",
        "Content-Transfer-Encoding": "8bit",
        "Plural-Forms": "nplurals=2; plural=(n != 1);",
    };
    const potObj = buildPoObject({ headers: potHeaders, catalog });
    return compilePoText(potObj, "# Cockpit Security translation template\n# SPDX-License-Identifier: LGPL-2.1-or-later");
}

function updateCatalogs() {
    const catalog = extractMessages();
    fs.mkdirSync(PO_DIR, { recursive: true });
    fs.writeFileSync(POT_FILE, compileTemplate(catalog));
    console.log(`Updated po/security.pot (${catalog.size} messages)`);

    for (const poFile of getPoFiles()) {
        const raw = fs.readFileSync(poFile, "utf8");
        const headerComment = extractHeaderComment(raw);
        const parsed = gettextParser.po.parse(raw, { defaultCharset: "utf8", validation: true });
        const merged = buildPoObject({
            headers: parsed.headers,
            catalog,
            existingTranslations: parsed.translations,
        });
        fs.writeFileSync(poFile, compilePoText(merged, headerComment));

        let translated = 0;
        let missing = 0;
        for (const [ctx, entries] of Object.entries(merged.translations)) {
            for (const [msgid, item] of Object.entries(entries)) {
                if (ctx === "" && msgid === "")
                    continue;
                const ok = item.msgstr.length > 0 && item.msgstr.every(s => Boolean(s.trim()));
                if (ok && !item.comments?.flag?.match(/\bfuzzy\b/))
                    translated++;
                else
                    missing++;
            }
        }
        console.log(`Updated ${path.relative(ROOT, poFile)} (${translated} translated, ${missing} missing)`);
    }
}

function placeholders(text) {
    return (text.match(/\$(?:\{[^}]+\}|\w+)/g) || []).sort().join(" ");
}

export function checkCatalogs() {
    const catalog = extractMessages();
    const poFiles = getPoFiles();
    const errors = [];

    if (!poFiles.length)
        errors.push("No .po translation files found in po/.");
    if (!fs.existsSync(POT_FILE) || fs.readFileSync(POT_FILE, "utf8") !== compileTemplate(catalog))
        errors.push("po/security.pot is missing or out of date. Run make po.");

    for (const poFile of poFiles) {
        const rel = path.relative(ROOT, poFile);
        const raw = fs.readFileSync(poFile, "utf8");
        const parsed = gettextParser.po.parse(raw, { defaultCharset: "utf8", validation: true });
        const nplurals = getPluralCount(parsed.headers["Plural-Forms"]);
        if (parsed.headers.Language !== path.basename(poFile, ".po"))
            errors.push(`${rel}: Language header does not match filename`);

        for (const entry of catalog.values()) {
            const ctx = entry.msgctxt || "";
            const item = parsed.translations[ctx]?.[entry.msgid];
            if (!item) {
                errors.push(`${rel}: missing translation for ${JSON.stringify(entry.msgid)}`);
                continue;
            }
            if (item.comments?.flag?.match(/\bfuzzy\b/)) {
                errors.push(`${rel}: fuzzy translation for ${JSON.stringify(entry.msgid)}`);
            }
            const expectedForms = entry.msgid_plural ? nplurals : 1;
            if (item.msgid_plural !== entry.msgid_plural || item.msgstr.length !== expectedForms)
                errors.push(`${rel}: incorrect plural forms for ${JSON.stringify(entry.msgid)}`);
            for (const [i, text] of item.msgstr.entries()) {
                const source = i === 0 ? entry.msgid : entry.msgid_plural || entry.msgid;
                if (!text.trim())
                    errors.push(`${rel}: empty translation for ${JSON.stringify(source)}`);
                else if (placeholders(text) !== placeholders(source))
                    errors.push(`${rel}: mismatched placeholders for ${JSON.stringify(source)} in msgstr[${i}]`);
            }
            const refs = (item.comments?.reference || "").split(/\s+/).sort();
            if (refs.join(" ") !== [...entry.references].sort().join(" "))
                errors.push(`${rel}: stale references for ${JSON.stringify(entry.msgid)}. Run make po.`);
        }

        for (const [ctx, entries] of Object.entries(parsed.translations)) {
            for (const msgid of Object.keys(entries)) {
                if (ctx === "" && msgid === "")
                    continue;
                if (!catalog.has(`${ctx}\u0004${msgid}`))
                    errors.push(`${rel}: obsolete/unused msgid ${JSON.stringify(msgid)}`);
            }
        }
    }

    return { catalogSize: catalog.size, poFiles, errors };
}

const isCli = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isCli) {
    const mode = process.argv[2] || "update";
    if (mode === "update") {
        updateCatalogs();
    } else if (mode === "check") {
        const { catalogSize, poFiles, errors } = checkCatalogs();
        if (errors.length) {
            console.error(`i18n check failed (${errors.length} issues across ${poFiles.length} PO files):`);
            for (const err of errors.slice(0, 50))
                console.error(`  - ${err}`);
            if (errors.length > 50)
                console.error(`  ... and ${errors.length - 50} more`);
            process.exit(1);
        }
        console.log(`i18n check passed (${catalogSize} messages across ${poFiles.length} PO files).`);
    } else {
        console.error(`Usage: node ./tools/po.mjs [update|check]`);
        process.exit(1);
    }
}
