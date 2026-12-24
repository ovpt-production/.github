/**
 * @name OVPT Security Hygiene: dbg!() macro left in production Rust code
 * @description Detects dbg!() debug macros outside #[test] and #[cfg(test)] items, which can
 *              leak sensitive internal state or tokens to stderr in production.
 *              Runs in observation mode (warning / medium) without blocking PR merges.
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.0
 * @precision high
 * @id ovpt/rust-dbg-macro-in-prod
 * @tags security
 *       ovpt
 *       external/cwe/cwe-532
 */

import rust

private predicate isTestAttribute(Attr a) {
  a.getMeta().getMetaPath().toAbbreviatedString() in ["test", "tokio::test", "async_std::test"]
  or
  a.getMeta().getMetaPath().toAbbreviatedString() = "cfg" and
  a.getMeta().(TokenTreeMeta).getTokenTree().toString().regexpMatch(".*\\btest\\b.*")
}

private predicate isInsideTestCode(AstNode n) {
  exists(AstNode anc, Attr a |
    anc = n.getParentNode*() and
    a.getParentNode() = anc and
    isTestAttribute(a)
  )
}

from MacroCall mc
where
  mc.getPath().toAbbreviatedString() = "dbg" and
  not isInsideTestCode(mc)
select mc,
  "OVPT Security Hygiene: `dbg!()` left in production Rust code may leak sensitive values to stderr; use structured tracing instead."
