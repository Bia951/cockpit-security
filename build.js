#!/usr/bin/env node
/* SPDX-License-Identifier: LGPL-2.1-or-later */

import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';

import { cleanPlugin } from './pkg/lib/esbuild-cleanup-plugin.js';
import { cockpitCompressPlugin } from './pkg/lib/esbuild-compress-plugin.js';
import { cockpitRemoveRHIconsPlugin } from './pkg/lib/cockpit-remove-rhicons-plugin.js';

const production = process.env.NODE_ENV === 'production';
const watchMode = process.argv.includes('-w') || process.argv.includes('--watch');
const outdir = './dist';
const nodePaths = ['pkg/lib'];

// Keep cockpit.js as a global external provided by ../base1/cockpit.js
const cockpitJSResolvePlugin = {
    name: 'cockpit-js-resolve',
    setup(build) {
        build.onResolve({ filter: /^cockpit$/ }, args => ({
            path: args.path,
            namespace: 'external-global',
        }));

        build.onLoad({ filter: /.*/, namespace: 'external-global' },
                     args => ({ contents: `module.exports = ${args.path}` }));
    },
};

const copyStaticPlugin = {
    name: 'copy-static-files',
    setup(build) {
        build.onEnd(result => {
            if (result.errors.length > 0)
                return;
            fs.mkdirSync(outdir, { recursive: true });
            fs.copyFileSync('src/index.html', path.join(outdir, 'index.html'));
            fs.copyFileSync('src/manifest.json', path.join(outdir, 'manifest.json'));
        });
    },
};

function watchDirs(dirs, onChange) {
    let timer = null;
    const trigger = filePath => {
        if (timer)
            clearTimeout(timer);
        timer = setTimeout(() => onChange(filePath), 120);
    };

    const visit = dir => {
        if (!fs.existsSync(dir))
            return;
        fs.watch(dir, {}, (ev, fname) => {
            if (ev === 'change' || ev === 'rename')
                trigger(path.join(dir, fname || ''));
        });
        for (const dirent of fs.readdirSync(dir, { withFileTypes: true })) {
            if (dirent.isDirectory())
                visit(path.join(dir, dirent.name));
        }
    };

    for (const dir of dirs)
        visit(dir);
}

const getTime = () => new Date().toTimeString().split(' ')[0];

async function run() {
    let esbuild;
    let sassPlugin;
    let cockpitPoEsbuildPlugin;
    try {
        esbuild = (await import('esbuild')).default;
        sassPlugin = (await import('esbuild-sass-plugin')).sassPlugin;
        cockpitPoEsbuildPlugin = (await import('./pkg/lib/cockpit-po-plugin.js')).cockpitPoEsbuildPlugin;
    } catch (error) {
        if (error?.code === 'ERR_MODULE_NOT_FOUND') {
            console.error('Missing build dependencies. Run `npm install` before building.');
            process.exit(1);
        }
        throw error;
    }

    const context = await esbuild.context({
        ...(!production ? { sourcemap: 'linked' } : {}),
        bundle: true,
        entryPoints: ['src/security.tsx'],
        external: ['*.woff', '*.woff2', '*.jpg', '*.svg', '../../assets*'],
        legalComments: 'external',
        loader: {
            '.js': 'jsx',
        },
        metafile: true,
        minify: production,
        nodePaths,
        outdir,
        target: ['es2021'],
        plugins: [
            cleanPlugin({ outdir }),
            cockpitJSResolvePlugin,
            sassPlugin({
                loadPaths: [...nodePaths, 'node_modules'],
                filter: /\.scss/,
                quietDeps: true,
                silenceDeprecations: ['if-function'],
            }),
            cockpitRemoveRHIconsPlugin(),
            copyStaticPlugin,
            cockpitPoEsbuildPlugin({
                subdirs: [''],
                src_directory: 'src',
            }),
            ...(production ? [cockpitCompressPlugin()] : []),
            {
                name: 'notify-end',
                setup(build) {
                    build.onEnd(result => {
                        if (result.errors.length === 0)
                            console.log(`${getTime()}: Build finished`);
                    });
                },
            },
        ],
    });

    try {
        const result = await context.rebuild();
        if (!watchMode && result.metafile) {
            fs.writeFileSync('metafile.json', JSON.stringify(result.metafile));
        }
    } catch (error) {
        if (!String(error).includes('Build failed'))
            console.error('build.js:', error);
        if (!watchMode) {
            await context.dispose();
            process.exit(1);
        }
    }

    if (watchMode) {
        console.log('Watching src/, pkg/lib/, po/ for changes...');
        watchDirs(['src', 'pkg/lib', 'po'], async changed => {
            console.log('Change detected:', changed);
            await context.cancel();
            try {
                await context.rebuild();
            } catch {
                // ignore in watch mode
            }
        });
        await new Promise(() => {});
    }

    await context.dispose();
}

run();
