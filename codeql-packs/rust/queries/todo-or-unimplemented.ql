/**
 * @name OVPT Reliability Hygiene: todo!() or unimplemented!() macro in production Rust
 * @description Detects todo!() or unimplemented!() macros outside #[test] and #[cfg(test)] items.
 *              Runs in observation mode (warning / medium) without blocking PR merges.
 * @kind problem
 * @problem.severity warning
 * @security-severity 4.5
 * @precision high
 * @id ovpt/rust-todo-or-unimplemented
 * @tags reliability
 *       security
 *       ovpt
 *       external/cwe/cwe-617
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
  mc.getPath().toAbbreviatedString() in ["todo", "unimplemented"] and
  not isInsideTestCode(mc)
select mc,
  "OVPT Reliability Hygiene: `" + mc.getPath().toAbbreviatedString() +
    "!()` left in production Rust code can trigger a runtime panic."
