# CLAUDE.md

## Rust doc conventions

### Style

- First line is a terse summary with no trailing period.
- Plain prose. No semicolons as sentence joiners: split into separate sentences.
- Do not enumerate a struct's fields in its top-level doc: the list rots when fields change. Describe purpose and usage
  instead.
- Bulleted lists are fine for genuinely enumerable semantic options (e.g. "applies at two levels: ..."), not as a
  substitute for fields.

### Intra-doc links

- Same type: `[`Self::foo`]`.
- Same crate: `[`crate::Foo`]` (not `[`other_crate::Foo`]`) so links resolve to the current crate's rustdoc, not an
  external one.
- Each crate's docs should stand on their own. Avoid cross-crate framing like "async counterpart to `other_crate::foo`".
- Examples on a method should use the type that owns the method (e.g. `PathConfig::default()` inside a `PathConfig`
  method, not `TransportConfig::default()`).

### Delegation vs. duplication

When a wrapper setter (e.g. `TransportConfig::initial_mtu`) mirrors a setter on an inner type (e.g.
`PathConfig::initial_mtu`):

- Full prose, constraints, and validation live on the canonical (inner) side.
- The wrapper body calls through, never reimplements: `self.path_config.initial_mtu(value)`, not
  `self.path_config.initial_mtu = value.max(...)`.
- The wrapper doc is a short summary scoped to its context. Example:
  `/// The RTT used before an RTT sample is taken on the default [`PathConfig`]`. Avoid empty phrasings like "See that
  method for details".

## Regenerating docs

- Three library crates only: `cargo doc -p quinn -p quinn-proto -p quinn-udp --no-deps`.
- Whole workspace: `cargo doc --workspace --no-deps`.
- `--no-deps` skips transitive dependency docs, which is much faster. Drop it if an intra-doc link into an external
  crate needs to resolve.
- Add `--open` to open the generated index in a browser.
