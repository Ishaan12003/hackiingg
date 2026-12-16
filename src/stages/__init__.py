"""One module per external tool. Each exposes ``run(config, paths, ...) -> list[ToolResult]``.

Wrappers are thin: they build the argument list for the battle-tested CLI tool and
delegate execution to :func:`stages.base.run_tool`. The orchestrator saves every
ToolResult and hands the produced files to the next stage.
"""
