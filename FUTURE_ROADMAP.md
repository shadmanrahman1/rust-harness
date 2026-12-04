# After Rust Harness V1

V1 is the verified Omnigent port. Put ideas here when they extend the pinned upstream product. Necessary migration glue and missing compatibility tests belong in PLAN.md.

| Later direction | Reuse first |
| --- | --- |
| Agent self-benchmarking over MCP | Evaluate a small wrapper around the upstream benchmark runner and existing MCP tooling. Expose registered benchmarks and independently owned acceptance criteria. |
| Expanded skill discovery or registry | Reuse the upstream skills mechanism and standard SKILL.md format. |
| Resource-aware scheduling | Start from observed worker and host resource use. Keep explicit limits and model choices visible. |
| Cost-aware routing | Preserve allowed models and account semantics. Benchmark accepted work per observed usage unit before claiming savings. |
| Second Brain integration | Use the public harness as a separate execution layer for that application. |
| Desktop shell changes | Consider a replacement only after the existing desktop workflow is covered and measurements justify the change. |

Revisit priority after V1 evidence and owner feedback.
