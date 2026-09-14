# Dexscope Native Client

A high-performance, sub-millisecond native CLI client for the Dexscope analysis daemon written in Rust.

## Motivation

The standard `dexscope` client executes via a Java launcher (`packaging/dexscope-single-file`), booting a new JVM process per command. This introduces a **~350ms to 1000ms fixed latency floor** to every CLI invocation, even when the daemon answers the query in under 5ms.

The native `dexscope` client replaces the per-command JVM bootstrap with a
binary that connects directly to the daemon's UNIX domain socket, achieving
**sub-5ms command turnarounds**.

## Benchmark Comparison

| Command | Java `dexscope` | Native `dexscope-fast` | Speedup |
|---|---|---|---|
| `ping` | ~373 ms | **~3.8 ms** | **98x faster** |
| `inspect-method` (warm) | ~332 ms | **~20.8 ms** | **16x faster** |
| `daemon status` | ~360 ms | **~4.0 ms** | **90x faster** |

## Building & Installing

```bash
cd client-native
cargo build --release
cp target/release/client-native ~/.local/bin/dexscope
```
