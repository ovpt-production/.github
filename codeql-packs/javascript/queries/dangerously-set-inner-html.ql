/**
 * @name OVPT Strict XSS Hygiene: dangerouslySetInnerHTML in React JSX
 * @description Detects usage of dangerouslySetInnerHTML in production React/TSX components.
 *              Runs in observation mode (warning / medium) without blocking PR merges.
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.0
 * @precision high
 * @id ovpt/js-dangerously-set-inner-html
 * @tags security
 *       ovpt
 *       external/cwe/cwe-079
 */

import javascript

from JSXAttribute attr
where attr.getName() = "dangerouslySetInnerHTML"
select attr,
  "OVPT Strict XSS Hygiene: avoid `dangerouslySetInnerHTML` in production React code; render structured JSX or sanitize explicitly."
