# Shared library for detection rules.
#
# Modules:
#   lolbins     — process-name frozensets and path heuristics
#   patterns    — pre-compiled regex patterns
#   scoring     — clamp / severity helpers
#   redis_keys  — namespaced Redis key builders for stateful rules
#
# Importing from a single place keeps rule files small, prevents regex
# re-compilation per call, and ensures consistent attribution across rules.
