# chaotic-cnn-crypto

A pure-chaos Rust cryptosystem workspace built on deterministic Q16.48 fixed-point arithmetic (`Fp64`) and coupled chaotic neural network (CNN) primitives.

## Workspace Layout

- `crates/chaos-core`: Pure, deterministic fixed-point algebra (`Fp64`), error types (`CoreError`), chaotic maps, and streaming primitives (zero `f32`/`f64`, zero I/O, zero non-chaos crypto dependencies).

## Development

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

## License

MIT — see [LICENSE](LICENSE).
