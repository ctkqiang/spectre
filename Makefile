# Makefile — colourful, verbose, developer-friendly entry points for spectre.
#
#   make                 # show this help (default target)
#   make setup           # bundle install
#   make test            # full test suite, offline
#   make check           # syntax + tests + gem build
#   make run ARGS="triage 8.8.8.8"
#
# Design rules:
#   * every target prints a magenta banner saying what it is about to do;
#   * every command it runs is echoed first as a dim "$" + cyan command —
#     copy any of those lines straight into a shell;
#   * output is coloured on a TTY and stays plain when piped, when
#     NO_COLOR=1, or with `make COLOR=` (force with `make COLOR=1`);
#   * every target is .PHONY and carries a trailing "## ..." description
#     that `make help` renders — when you add a target, add the comment.
#
# Overrides: `make VAR=value ...` (see the Variables section of `make help`).

.DEFAULT_GOAL := help

# Fail a recipe on its first failing command, propagate pipe failures,
# and run every recipe line in bash.
SHELL       := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c

# ── toolchain (override: make test BUNDLE=bundle3.4) ───────────────────
RUBY   ?= ruby
BUNDLE ?= bundle
GEM    ?= gem

# ── project paths ─────────────────────────────────────────────────────
GEMSPEC := spectre.gemspec
CLI     := exe/spectre

# The CLI straight from ./lib — the README's `ruby -Ilib exe/spectre`,
# run through bundler so the gemspec's runtime deps resolve.
RUN := $(BUNDLE) exec $(RUBY) -Ilib $(CLI)

# `make run` with no ARGS prints the CLI help instead of erroring.
ARGS ?= --help

# Deferred (=, not :=): evaluated only when a target references it, so
# `make help` / `make test` never pay for a ruby startup.
VERSION = $(shell $(RUBY) -Ilib -e 'require "spectre/version"; print Spectre::VERSION')

# ── colour ────────────────────────────────────────────────────────────
# Non-empty when stderr is a terminal and NO_COLOR is unset; make's
# $(shell) inherits our stderr, so this tracks an interactive run.
# Override either way: `make COLOR=1 help` (force on) / `make COLOR=`.
COLOR := $(shell [ -t 2 ] && [ -z "$${NO_COLOR:-}" ] && printf 'yes')
ifneq ($(COLOR),)
C_BOLD    := \033[1m
C_DIM     := \033[2m
C_GREEN   := \033[32m
C_CYAN    := \033[36m
C_RED     := \033[31m
C_YELLOW  := \033[33m
C_MAGENTA := \033[35m
C_OFF     := \033[0m
else
C_BOLD    :=
C_DIM     :=
C_GREEN   :=
C_CYAN    :=
C_RED     :=
C_YELLOW  :=
C_MAGENTA :=
C_OFF     :=
endif

# ── output helpers ────────────────────────────────────────────────────
# NOTE: `call` splits arguments on commas — keep banner texts and commands
# comma-free (write "and" or use an em dash instead of a comma).
# The @ always lives on the call site so make honours it before expansion.

# $(call banner,TEXT) — magenta "==> " + bold TEXT.
define banner
printf '%b\n' '$(C_MAGENTA)==>$(C_OFF) $(C_BOLD)$(1)$(C_OFF)'
endef

# $(call exec,COMMAND) — echo COMMAND as dim "$" + cyan command, then run it.
define exec
printf '%b\n' '    $(C_DIM)$ $(C_CYAN)$(1)$(C_OFF)'; $(1)
endef

# $(call step,TEXT,COMMAND) — banner + exec in one line (the common case).
define step
printf '%b\n' '$(C_MAGENTA)==>$(C_OFF) $(C_BOLD)$(1)$(C_OFF)'; printf '%b\n' '    $(C_DIM)$ $(C_CYAN)$(2)$(C_OFF)'; $(2)
endef

# ── triage convenience flags ──────────────────────────────────────────
# make triage LIVE=1 → add the opt-in network enrichment flag.
ifneq ($(LIVE),)
TRIAGE_FLAGS := --live
TRIAGE_MODE  := offline then opt-in --live enrichment
else
TRIAGE_FLAGS :=
TRIAGE_MODE  := offline — no sockets opened
endif

# help runs as a single shell with SIGPIPE ignored and stderr quieted, so
# `make help | head` is a clean early exit instead of "Error 141" + noise.
help: ## Show this help (default target).
	@trap '' PIPE; set +e; exec 2>/dev/null; \
	printf '%b\n' '$(C_BOLD)$(C_CYAN)make — spectre$(C_OFF) $(C_DIM)· offline-first IR OSINT triage$(C_OFF)'; \
	printf '%b\n' '$(C_DIM)────────────────────────────────────────────────────────────$(C_OFF)'; \
	printf '\n%b\n' '$(C_YELLOW)TARGETS$(C_OFF)$(C_DIM) — each one echoes the exact command it runs$(C_OFF)'; \
	grep -E '^[A-Za-z0-9_-]+:.*## ' $(MAKEFILE_LIST) \
	  | while IFS= read -r line; do \
	      printf '  $(C_CYAN)%-16s$(C_OFF) %s\n' "$${line%%:*}" "$${line#*## }"; \
	    done; \
	printf '\n%b\n' '$(C_YELLOW)VARIABLES$(C_OFF)$(C_DIM) — make VAR=value ...$(C_OFF)'; \
	printf '  $(C_GREEN)%-19s$(C_OFF) %s\n' 'PATTERN=<regex>' 'filter tests: make test-focus PATTERN=/Cli/'; \
	printf '  $(C_GREEN)%-19s$(C_OFF) %s\n' 'FILE=<path>'     'one test file: make test-one FILE=test/cli_test.rb'; \
	printf '  $(C_GREEN)%-19s$(C_OFF) %s\n' 'ARGS=<words>'    'CLI args: make run ARGS="triage 1.2.3.4 --format json"'; \
	printf '  $(C_GREEN)%-19s$(C_OFF) %s\n' 'IP=<addr> LIVE=1' 'make triage IP=1.2.3.4 (LIVE=1 adds --live)'; \
	printf '  $(C_GREEN)%-19s$(C_OFF) %s\n' 'NO_COLOR=1'      'disable colour (piped output is plain anyway)'; \
	printf '  $(C_GREEN)%-19s$(C_OFF) %s\n' 'COLOR=1 / COLOR=' 'force colour on / force it off'; \
	printf '\n%b\n' '$(C_YELLOW)EXAMPLES$(C_OFF)'; \
	printf '  %b%-26s%b %b\n' '$(C_GREEN)' 'make setup && make test' '$(C_OFF)' '$(C_DIM)# bundle install then the suite$(C_OFF)'; \
	printf '  %b%-26s%b %b\n' '$(C_GREEN)' 'make check' '$(C_OFF)' '$(C_DIM)# syntax + tests + gem build$(C_OFF)'; \
	printf '  %b%-26s%b %b\n' '$(C_GREEN)' 'make -n triage IP=1.2.3.4' '$(C_OFF)' '$(C_DIM)# preview without running$(C_OFF)'; \
	printf '  %b%-26s%b %b\n' '$(C_GREEN)' 'make clean' '$(C_OFF)' '$(C_DIM)# drop *.gem, pkg/, checksums/$(C_OFF)'; \
	printf '\n'; \
	true

.PHONY: help setup versions test test-verbose test-focus test-one test-slow \
        test-isolated console run sync triage stats sources syntax build \
        install-gem release check clean

setup: ## Install gem dependencies (bundle install).
	@$(call banner,install gem dependencies)
	@printf '%b\n' '$(C_DIM)    $(shell $(RUBY) -v)$(C_OFF)'
	@$(call exec,$(BUNDLE) install)

versions: ## Print the toolchain versions in use.
	@$(call banner,toolchain versions)
	@$(call exec,$(RUBY) -v)
	@$(call exec,$(BUNDLE) -v)
	@$(call exec,$(BUNDLE) exec rake --version)
	@$(call exec,$(GEM) --version)

test: ## Run the full test suite (offline — no network required).
	@$(call step,run the full test suite — offline by design,$(BUNDLE) exec rake test)

test-verbose: ## Run the suite verbosely: one line per test (minitest --verbose).
	@$(call step,run the full test suite verbosely,A=--verbose $(BUNDLE) exec rake test)

test-focus: ## Run only tests matching PATTERN (regexp form): make test-focus PATTERN=/Cli/
	@test -n "$(PATTERN)" || { printf '%b\n' '$(C_RED)usage: make test-focus PATTERN=<regexp>   e.g. PATTERN=/Cli/ or PATTERN=/test_triage/$(C_OFF)' >&2; exit 2; }
	@$(call step,run tests matching "$(PATTERN)",N='$(PATTERN)' $(BUNDLE) exec rake test)

test-one: ## Run one test file: make test-one FILE=test/cli_test.rb
	@test -n "$(FILE)" || { printf '%b\n' '$(C_RED)usage: make test-one FILE=test/<name>_test.rb$(C_OFF)' >&2; exit 2; }
	@$(call step,run single test file $(FILE),$(BUNDLE) exec $(RUBY) -Ilib -Itest $(FILE))

test-slow: ## Run the suite and report the 25 slowest tests (rake test:slow).
	@$(call step,run the suite and rank the slowest tests,$(BUNDLE) exec rake test:slow)

test-isolated: ## Run each test file on its own — catches inter-file dependency bugs.
	@$(call step,run every test file in isolation,$(BUNDLE) exec rake test:isolated)

console: ## Open an IRB console with spectre loaded (bin/console).
	@$(call step,open IRB with spectre loaded,$(BUNDLE) exec $(RUBY) bin/console)

run: ## Run the CLI from source: make run ARGS="triage 8.8.8.8"
	@$(call step,run the spectre CLI from ./lib,$(RUN) $(ARGS))

sync: ## Sync every keyless feed into ./data — the one step that uses the network.
	@$(call step,sync all keyless feeds into ./data — network,$(RUN) sync --all)

triage: ## Triage an IP: make triage IP=1.2.3.4 [LIVE=1]
	@test -n "$(IP)" || { printf '%b\n' '$(C_RED)usage: make triage IP=<addr> [LIVE=1]$(C_OFF)' >&2; exit 2; }
	@$(call step,triage $(IP) — $(TRIAGE_MODE),$(RUN) triage $(IP) $(TRIAGE_FLAGS))

stats: ## Show what the local cache knows (spectre db stats).
	@$(call step,show local cache stats,$(RUN) db stats)

sources: ## List the configured sources and their last sync time (spectre sources).
	@$(call step,list data sources and sync state,$(RUN) sources)

syntax: ## Syntax-check every Ruby file (ruby -c) and shell script (bash -n).
	@$(call banner,syntax-check every Ruby file and shell script)
	@count=0; status=0; \
	check() { \
	  count=$$((count + 1)); \
	  printf '  %b%-46s%b' '$(C_DIM)' "$$1" '$(C_OFF)'; \
	  shift; \
	  if "$$@" >/dev/null; then \
	    printf '%bOK%b\n' '$(C_GREEN)' '$(C_OFF)'; \
	  else \
	    printf '%bFAIL%b\n' '$(C_RED)' '$(C_OFF)'; \
	    status=1; \
	  fi; \
	}; \
	for f in $$(find lib test -name '*.rb' -print | sort) $(CLI) bin/console; do \
	  check "$$f" $(RUBY) -c "$$f"; \
	done; \
	check bin/setup bash -n bin/setup; \
	if [ $$status -eq 0 ]; then \
	  printf '%b\n' "$(C_GREEN)✔ $$count files OK$(C_OFF)"; \
	else \
	  printf '%b\n' "$(C_RED)✗ syntax errors found$(C_OFF)"; \
	fi; \
	exit $$status

build: ## Build the gem: gem build spectre.gemspec → ./spectre-<version>.gem
	@$(call step,build the gem,$(GEM) build $(GEMSPEC))

install-gem: ## Build and install the gem into your system gems (rake install).
	@$(call step,build and install the gem into system gems,$(BUNDLE) exec rake install)

release: ## Release: tag v<version>, build, and push the gem to rubygems.org.
	@printf '%b\n' '$(C_MAGENTA)==>$(C_OFF) $(C_RED)$(C_BOLD)RELEASE — tag v$(VERSION) and push spectre to rubygems.org$(C_OFF)'
	@$(call exec,$(BUNDLE) exec rake release)

check: syntax test build ## Everything a commit should pass: syntax + tests + gem build.
	@printf '%b\n' '$(C_GREEN)$(C_BOLD)✔ all checks passed — syntax + tests + gem build$(C_OFF)'

clean: ## Remove build artifacts: *.gem, pkg/, checksums/ (./data is untouched).
	@$(call banner,remove build artifacts — ./data is untouched)
	@$(call exec,rm -f ./*.gem)
	@$(call exec,rm -rf pkg checksums)
