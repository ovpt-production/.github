/**
 * @name OVPT Zero-Trust TLS: disabled certificate verification in Python
 * @description Detects ssl._create_unverified_context or ssl.CERT_NONE in production Python code.
 *              Runs in observation mode (warning / medium) without blocking PR merges.
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.0
 * @precision high
 * @id ovpt/py-ssl-unverified-context
 * @tags security
 *       ovpt
 *       external/cwe/cwe-295
 */

import python

from Attribute a
where a.getName() in ["_create_unverified_context", "CERT_NONE"]
select a,
  "OVPT Zero-Trust TLS: disabled certificate verification (`" + a.getName() +
    "`) detected in production Python code."
