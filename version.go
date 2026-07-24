// Package veylux declares the protocol-level constants that identify this
// specification and its reference implementation — analogous to a genesis
// block anchoring a chain's origin. There is no company behind these
// numbers. Anyone forking or extending the protocol is free to do so;
// this file exists so implementations can identify which spec version
// they're compatible with.
package veylux

import "time"

// ProtocolVersion follows semantic versioning independent of any single
// implementation's release cadence. Breaking changes to the wire format,
// scoring formula, or event semantics bump the major version.
const ProtocolVersion = "0.1.0"

// GenesisTime marks the reference implementation's first commit — the
// protocol's origin point, in the same spirit as Bitcoin's genesis block
// timestamp. It has no cryptographic significance here (there is no chain
// yet), it's a documentation anchor.
var GenesisTime = time.Date(2026, time.July, 18, 0, 0, 0, 0, time.UTC)

// Name is the canonical protocol name.
const Name = "Veylux"

// Tagline captures the core mechanic in one line: reputation that must be
// earned through verified outcomes and backed by real economic stake,
// resistant to fabrication by mass fake identities.
const Tagline = "Trust that costs something to fake."
