# Correlation engine package.
#
# Layered ON TOP of the existing single-event detection engine — it
# does not replace it. After incidents have been created by the
# detection pipeline, the correlation worker periodically scans recent
# incidents for multi-incident attack patterns and emits AttackChain
# records via chain_manager.
#
# Modules:
#   base       — CorrelationRule abstract class + ChainResult / CorrelationContext
#   registry   — auto-discovery of CorrelationRule subclasses in rules/
#   engine     — run_correlation_pipeline(incidents, context)
#   worker     — start_correlation_worker() background task
#   rules/     — concrete correlation rules (one .py per pattern)
