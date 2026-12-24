/**
 * @name OVPT Strict CSP Hygiene: dynamic eval or Function constructor
 * @description Detects direct eval(...) or new Function(...) calls in production JS/TS code.
 *              Runs in observation mode (warning / medium) without blocking PR merges.
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.0
 * @precision high
 * @id ovpt/js-eval-or-function-ctor
 * @tags security
 *       ovpt
 *       external/cwe/cwe-095
 */

import javascript

from InvokeExpr inv
where
  (inv instanceof CallExpr and inv.getCalleeName() = "eval") or
  (inv instanceof NewExpr and inv.getCalleeName() = "Function")
select inv,
  "OVPT Strict CSP Hygiene: dynamic code evaluation (`eval` / `new Function`) is prohibited in production code."
