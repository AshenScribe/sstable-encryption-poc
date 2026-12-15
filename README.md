# SSTable Encryption at Rest — POC

[CEP-67: Encryption at Rest](https://cwiki.apache.org/confluence/spaces/CASSANDRA/pages/467436640/CEP-67+Encryption+at+Rest).

## What this POC tests
- **Fixed-size encryption records:** AES-256-GCM with 128-bit authentication tags. Tested 4 KiB, 16 KiB and 64 KiB physical records.
- **Random-access file I/O:** [Logical-to-physical offset translation](https://cwiki.apache.org/confluence/spaces/CASSANDRA/pages/467436640/CEP-67+Encryption+at+Rest#CEP67%3AEncryptionatRest-Logical-to-physicalmapping), arbitrary reads across record boundaries, and handling of partial final records.
- **Key derivation:** HKDF-SHA-256, per-component salts, record-index-based nonces and authenticated additional data (AAD).
- **Metadata integrity:** Binary sidecar metadata authenticated using HMAC-SHA-256.
- **Record cache:** Optional LRU cache of authenticated plaintext records, with configurable capacity and hit/miss/eviction statistics.
- **Streaming experiment:** Compares encrypted-file transfer with decrypt-and-re-encrypt transfer over TLS 1.3.
- **Cryptographic providers:** Benchmarks the default JDK provider and optional Amazon Corretto Crypto Provider (ACCP).

## Benchmarks

This POC has three benchmarks:

| Benchmark | What it measures |
|---|---|
| GCM throughput | Encryption/decryption throughput across record sizes, buffer types and thread counts. |
| Random reads | Read latency, physical I/O, decryption amplification and record-cache effectiveness. |
| Streaming | Transfer time, CPU consumption and wire bytes for two transfer strategies. |

Random-read experiments support configurable read sizes, record sizes, cache capacities and access distributions (uniform and hot-set).

## Observations

### AES-GCM Throughput

![AES-GCM throughput](benchmark/gcm-throughput.png)

### Random-Read Latency

![Random-read latency](benchmark/random-read-latency.png)

### Decryption Amplification

![Decryption amplification](benchmark/decryption-amplification.png)

### 1. Sequential throughput

**Hardware**: Ryzen 7 7840HS with JDK 25, single-thread heap-buffer measurements:

| Plaintext record | Encryption | Decryption |
|---:|---:|---:|
| 4,080 B | 5,540 MB/s | 5,595 MB/s |
| 16,368 B | 9,292 MB/s | 7,407 MB/s |
| 65,520 B | 11,197 MB/s | 8,153 MB/s |

Larger records provide better sequential cryptographic throughput.

### 2. Random-read amplification

Larger records require more data to be decrypted to satisfy small logical reads.
For example, with no record cache:

| Record size | 100 B read | 1 KiB read | 4 KiB read |
|---|---:|---:|---:|
| 4 KiB | 41.78× | 4.98× | 2.00× |
| 16 KiB | 164.68× | 16.99× | 5.00× |
| 64 KiB | 656.22× | 64.98× | 17.00× |

These results use uniform random reads against a 1 GiB encrypted file with a warm OS page cache.

### 3. Record-size trade-off

A subsequent 16 KiB logical-read experiment used (uniform, 80/20 hot-set, Zipfian, sequential, plus buffered vs. O_DIRECT I/O) workloads.

Without a record cache:

| Record size | Mean latency | p99 latency | Decryption amplification |
|---|---:|---:|---:|
| 4 KiB | ~198 µs | ~332 µs | ~1.25× |
| 16 KiB | ~152 µs | ~218 µs | ~2.00× |
| 64 KiB | ~175 µs | ~358 µs | ~5.02× |

In this workload, 16 KiB records produced the lowest mean and p99 latency. The 4 KiB configuration minimized decryption amplification but had higher latency.

## Conclusion

The experiments demonstrate a trade-off between sequential throughput and random-read efficiency:

- 64 KiB records perform best in the isolated sequential throughput benchmark.
- Smaller records reduce unnecessary decryption during random reads.
- Record caching helps, but does not eliminate the impact of record granularity.
- 16 KiB emerged as a promising compromise in the tested random-read workloads.

The results do not establish an optimal production record size. Actual Cassandra SSTable integration, compressed read-path benchmarks and representative workloads are still needed.

## To obtain these benchmarks

```bash
mvn clean package
# 1. Sequential GCM throughput (Observation 1)
java -jar target/benchmarks.jar GcmThroughputBenchmark -t 1 -p bufferMode=HEAP

# 2. Uniform random-read amplification (Observation 2)
java -Dreadbench.dir=./bench-data -jar target/benchmarks.jar RandomReadBenchmark \
  -p slotSize=4096,16384,65536 -p readSize=100,1024,4096 \
  -p distribution=UNIFORM -p ioMode=BUFFERED -p pageCacheMode=WARM -p cacheBytes=0

# 3. 16 KiB Zipfian O_DIRECT comparison (Observation 3)
mkdir -p results && \
java -Dreadbench.dir=./bench-data -jar target/benchmarks.jar RandomReadBenchmark \
  -p slotSize=4096,16384,65536 -p readSize=16384 \
  -p distribution=ZIPFIAN -p ioMode=DIRECT -p pageCacheMode=COLD \
  -p cacheBytes=0,67108864,268435456 -p cryptoMode=HEAP_STAGED \
  -t 4 -prof gc -rf csv -rff results/matrix-16k-zipf-direct.csv

# 4. TLS 1.3 streaming comparison
java -cp target/benchmarks.jar org.bench.sstable.encryption.StreamingHarness \
  --file-bytes 1073741824 --dir ./bench-data --slot-size 65536 --warmup 1 --iterations 3
```