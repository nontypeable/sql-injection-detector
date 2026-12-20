# AIR Memory Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Preserve memory and struct operations in AIR.
**Architecture:** Extend the existing SSA converter and operation vocabulary; keep memory analysis separate.
**Tech Stack:** Go, x/tools/go/ssa v0.52.0.
**Spec:** ../specs/2026-11-25-air-memory-design.md

## Global Constraints

Goroutines, channels, reflect and unsafe remain outside scope. Preserve existing user changes. No dependency additions.

## Review Focus

Field zero with JSON omitempty; nested field addresses; store has no result; non-dereference unary operations remain unknown; existing taint approximation must not regress.

### Task 1: Translation and format

Files: internal/air/air.go, internal/frontend/emit.go, internal/frontend/memory_test.go, internal/taint/taint.go, docs/air-format.md.

Interfaces: Convert(*ssa.Function) *air.Function unchanged; five new Op constants, Index reused for field number, Const for allocated type, version 2.

- [x] Add real-source conversion tests asserting operands and operation metadata, including JSON round-trip and unary fallback.
- [x] Run go test ./internal/frontend and observe unsupported-operation failures.
- [x] Implement five operations, preserve existing taint approximation for new operations, update format specification.
- [x] Run go test ./..., go vet ./..., and direct/safe CLI examples; inspect changes.

Verification: full suite and vet passed; direct example reports SQL injection, safe parameterized example reports none; both emit AIR version 2. Independent review approved implementation. Context7 quota exhausted; API checked against installed x/tools v0.52.0 source.

Ruling: for the value-field test use the non-addressable result of identity(s), since SSA lowers an addressable parameter's selector to field_addr/load. This exercises actual Field rather than depending on a particular optimization.

Execution: inline in the existing workspace because the converter and format documentation are already untracked user work here. No commits requested.
