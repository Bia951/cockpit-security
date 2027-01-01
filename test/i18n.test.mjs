/* SPDX-License-Identifier: LGPL-2.1-or-later */

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";

import { cockpitPoEsbuildPlugin } from "../pkg/lib/cockpit-po-plugin.js";

// Model the ordering and regional fallbacks in Cockpit's parse_accept_language().
function parseAcceptLanguage(acceptLanguage) {
    const localesWithQ = [];
    for (const rawEntry of String(acceptLanguage || "").split(",")) {
        const entry = rawEntry.trim().toLowerCase();
        if (!entry)
            continue;
        const [rawLocale, qStr] = entry.split(";q=");
        const q = Number(qStr || 1);
        if (!Number.isFinite(q))
            continue;
        let locale = rawLocale.trim();
        while (locale) {
            localesWithQ.push([locale, q]);
            const idx = locale.lastIndexOf("-");
            locale = idx >= 0 ? locale.slice(0, idx) : "";
        }
    }
    localesWithQ.sort((a, b) => b[1] - a[1]);

    const results = [];
    for (const [locale] of localesWithQ) {
        if (locale === "en")
            break;
        if (!results.includes(locale))
            results.push(locale);
    }
    return results;
}

// Mirrors Package.PO_JS_RE & Package.load_translation() in cockpit/src/cockpit/packages.py
function scanPackageTranslations(dir) {
    const PO_JS_RE = /^(po|po\.manifest)\.([^.]+)\.js(\.gz)?$/;
    const translations = { "po.js": {}, "po.manifest.js": {} };
    for (const name of fs.readdirSync(dir)) {
        const match = PO_JS_RE.exec(name);
        if (!match)
            continue;
        const basename = match[1];
        const lowerLocale = match[2].toLowerCase().replace(/_/g, "-");
        translations[`${basename}.js`][lowerLocale] = path.join(dir, name);
    }
    return translations;
}

function loadTranslation(translations, target, acceptLanguage) {
    for (const locale of parseAcceptLanguage(acceptLanguage)) {
        if (translations[target][locale])
            return fs.readFileSync(translations[target][locale], "utf8");
    }
    return "";
}

function readBundle(code) {
    let bundle;
    vm.runInNewContext(code, { cockpit: { locale(po) { bundle = po; } } });
    assert.ok(bundle, "expected a call to cockpit.locale()");
    return bundle;
}

const languages = [
    ["de-DE", "de", "Sicherheit", "Sperre", ["$0 Tag", "$0 Tage"]],
    ["es-ES", "es", "Seguridad", "bloquear", ["$0 día", "$0 días"]],
    ["fr-FR", "fr", "Sécurité", "bannir", ["$0 jour", "$0 jours"]],
    ["it-IT", "it", "Sicurezza", "blocco", ["$0 giorno", "$0 giorni"]],
    ["ja-JP", "ja", "セキュリティー", "ブロック", ["$0 日"]],
    ["ko-KR", "ko", "보안", "차단", ["$0일"]],
    ["pt-BR", "pt_BR", "Segurança", "banir", ["$0 dia", "$0 dias"]],
    ["ru-RU", "ru", "Безопасность", "блокировка", ["$0 день", "$0 дня", "$0 дней"]],
    ["zh-CN", "zh_CN", "安全", "封禁", ["$0 天"]],
    ["zh-TW", "zh_TW", "安全性", "封鎖", ["$0 天"]],
];

test("manifest.json contains only English source keywords (localized via po.manifest.<lang>.js)", () => {
    const manifest = JSON.parse(fs.readFileSync("src/manifest.json", "utf8"));
    const matches = manifest.menu.index.keywords.flatMap(k => k.matches);
    assert.equal(manifest.menu.index.label, "Security");
    assert.ok(matches.every(m => /^[\x20-\x7e]+$/.test(m)), "manifest keywords should be ASCII English source strings");
});

test("index.html does not hardcode lang='en' and loads base1/po.js and local po.js before security.js", () => {
    const html = fs.readFileSync("src/index.html", "utf8");
    assert.equal(/\blang\s*=/.test(html), false, "index.html should not hardcode lang attribute");
    const cockpitIdx = html.indexOf('<script src="../base1/cockpit.js"></script>');
    const basePoIdx = html.indexOf('<script src="../base1/po.js"></script>');
    const localPoIdx = html.indexOf('<script src="po.js"></script>');
    const appIdx = html.indexOf('<script src="security.js"></script>');
    assert.ok(cockpitIdx > 0 && basePoIdx > cockpitIdx && localPoIdx > basePoIdx && appIdx > localPoIdx);
});

test("Cockpit page and menu bundles support browser preferences, regional fallbacks and plural forms", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cockpit-security-po-"));
    try {
        let onEndCb = null;
        const plugin = cockpitPoEsbuildPlugin({ subdirs: [""], src_directory: "src" });
        plugin.setup({
            initialOptions: { outdir: tmpDir },
            onEnd(cb) {
                onEndCb = cb;
            },
        });
        assert.equal(typeof onEndCb, "function");
        onEndCb({ errors: [] });

        const translations = scanPackageTranslations(tmpDir);
        const manifest = JSON.parse(fs.readFileSync("src/manifest.json", "utf8"));
        const keywords = manifest.menu.index.keywords.flatMap(k => k.matches);
        for (const [region, lang, title, ban, days] of languages) {
            const header = `en;q=0.5,${region},de;q=0.4`;
            const page = readBundle(loadTranslation(translations, "po.js", header));
            const menu = readBundle(loadTranslation(translations, "po.manifest.js", header));
            for (const bundle of [page, menu]) {
                assert.equal(bundle[""].language, lang);
                assert.equal(bundle.Security[1], title);
            }
            assert.equal(menu.ban[1], ban);
            for (const keyword of keywords)
                assert.ok(menu[keyword]?.[1], `${lang}: missing keyword ${keyword}`);
            for (const key of ["Firewall", "Items per page", "PackageKit crashed", "Ban IP address"])
                assert.ok(page[key]?.[1], `${lang}: missing page string ${key}`);

            const plural = page[""]["plural-forms"];
            const counts = [0, 1, 2, 5, 11, 21, 22];
            const expected = {
                ru: [2, 0, 1, 2, 2, 0, 1],
                fr: [0, 0, 1, 1, 1, 1, 1],
            }[lang] ?? (days.length === 1 ? counts.map(() => 0) : [1, 0, 1, 1, 1, 1, 1]);
            assert.deepEqual(counts.map(n => Number(plural(n))), expected, lang);
            assert.deepEqual(Array.from(page["$0 day"]).slice(1), days);
        }
        for (const target of ["po.js", "po.manifest.js"]) {
            assert.equal(loadTranslation(translations, target, "zh-cn"), loadTranslation(translations, target, "zh-CN,zh;q=0.9"));
            assert.equal(loadTranslation(translations, target, "en-US,en;q=0.9,fr;q=0.8"), "");
            assert.equal(loadTranslation(translations, target, "nl-NL,nl;q=0.9"), "");
        }
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});
