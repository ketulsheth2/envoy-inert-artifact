---
status: accepted
---

# Clean-room repository against upstream Envoy only

This work originated from operating a vendor's proprietary Envoy distribution, and the
temptation is to build the harness inside that distribution where the domain knowledge lives.
We build instead in a standalone repository pinned to a public upstream Envoy release,
because the artifact has to be reproducible by a reviewer who has no access to any vendor
tree, and because a dual-company collaboration cannot afford either employer's legal review
on the critical path.

## Consequences

Motivating examples observed in a proprietary tree may inform where we look, but may never
appear in the paper, and may never be cited as evidence. Anything we want to claim has to be
re-established against the pin in `ENVOY_PIN`. In exchange, neither co-author's employer has
a veto over publication.
