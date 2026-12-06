# Strict assurance and real-app interface parity

Fourteen checks passed against the pinned synthetic fixtures.

The integration driver uses the separate lab's reset and database-inspection
helpers. It independently verifies whether a peer changes the victim password,
then resets the fixture before each Gate execution.

- Read assertions and principal preflight agree across the synchronous HTTP API,
  JSON case CLI and offline job envelope in both modes.
- A malformed credential and a valid credential for the wrong principal each
  fail the API preflight with no resource executions or findings, in both modes.
- A YAML policy's `verify:` block and API write verification agree in both
  modes, with an owner control and strict preflight for owner and peer. The
  vulnerable mode finds the peer write; protected mode verifies its denial.

These results apply only to the recorded fixtures and configuration.
