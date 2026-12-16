PACKAGE = security
DISTDIR = dist
DESTDIR ?=
PREFIX ?= /usr/local
COCKPITDIR = $(DESTDIR)$(PREFIX)/share/cockpit/$(PACKAGE)
LOCALDIR = $(HOME)/.local/share/cockpit/$(PACKAGE)

.PHONY: build build-prod watch typecheck test check install devel-install devel-uninstall clean

build:
	node ./build.js

build-prod:
	NODE_ENV=production node ./build.js

watch:
	node ./build.js -w

typecheck:
	npx tsc --noEmit

test:
	node --test test/*.test.mjs

check: typecheck test build

install: build-prod
	rm -rf "$(COCKPITDIR)"
	mkdir -p "$(COCKPITDIR)"
	cp -R "$(DISTDIR)"/. "$(COCKPITDIR)"/

devel-install: build
	mkdir -p "$(HOME)/.local/share/cockpit"
	rm -rf "$(LOCALDIR)"
	ln -s "$(PWD)/$(DISTDIR)" "$(LOCALDIR)"

devel-uninstall:
	rm -rf "$(LOCALDIR)"

clean:
	rm -rf "$(DISTDIR)" metafile.json runtime-npm-modules.txt
