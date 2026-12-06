# beichen-voice

Independent Rust/WASM proximity-voice plugin for BeichenMC with Simple Voice Chat (compat v20, AES-128-GCM)-compatible commands/config/protocol over `beichenmc:udp`.

Target runtime: **BeichenMC `v0.2.0-mc26.3`** (`beichenmc:plugin` WIT / `wasm32-wasip2`).

## Build

```bash
rustup target add wasm32-wasip2
cargo build --release -p voice --target wasm32-wasip2
```

Output component: `target/wasm32-wasip2/release/voice.wasm`

### Host unit tests (`voice-core`)

```bash
cargo test --target x86_64-unknown-linux-gnu -p voice-core
```

## Interoperability Notice

This is an independent Rust implementation built for BeichenMC. No upstream source code is copied or bundled. Not affiliated with or endorsed by Simple Voice Chat or its authors.

## License

MIT License (see `LICENSE`).
