---
status: accepted
---

# Decide inertness by execution, not by static analysis

Every prior approach to unenforced configuration is static: Ciri prompts an LLM with config
plus retrieved code, ConfigX does static interaction analysis, Spex infers constraints from
source, and "unused option" detection asks whether a parameter is referenced in reachable
code. We decide inertness by running a real Envoy and observing whether any request
distinguishes a control's strict setting from its lax setting, because a control can be
called, consumed, and reachable and still admit every input.

## Considered options

Static analysis alone was rejected because of a concrete counterexample: a sigalg allowlist
whose guard compares a 16-bit algorithm identifier against a boolean, so the comparison is
true for both valid and invalid algorithms and the allowlist admits everything. The function
is called, its return value is used, and the data reaches reachable code, so no static
technique in the related work flags it. Only performing a handshake with a bogus algorithm
reveals it.

Trusting the LLM's own verdict was also rejected. The LLM proposes witnesses; execution
decides truth. This is what lets us claim soundness for every reported inertness result
without claiming anything about the model.

## Consequences

Findings are sound but not complete: we can prove a control is enforced by exhibiting a
witness, and we can only ever report inertness *relative to the witness suite we generated*.
Every inertness claim in the paper must be stated that way.
