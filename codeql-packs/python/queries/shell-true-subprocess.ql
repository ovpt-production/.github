/**
 * @name OVPT Security Hygiene: subprocess call with shell=True
 * @description Detects subprocess calls invoked with shell=True in production Python code.
 *              Runs in observation mode (warning / medium) without blocking PR merges.
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.0
 * @precision high
 * @id ovpt/py-shell-true-subprocess
 * @tags security
 *       ovpt
 *       external/cwe/cwe-078
 */

import python

from Call c, Keyword kw
where
  kw = c.getAKeyword() and
  kw.getArg() = "shell" and
  kw.getValue().(BooleanLiteral).booleanValue() = true and
  (
    c.getFunc().(Attribute).getName() in ["run", "Popen", "call", "check_call", "check_output"] or
    c.getFunc().(Name).getId() in ["Popen", "call", "check_call", "check_output"]
  )
select c,
  "OVPT Security Hygiene: `shell=True` in subprocess invocation; pass an explicit argument list instead."
