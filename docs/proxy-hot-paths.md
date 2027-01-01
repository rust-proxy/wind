# Measuring proxy hot paths

Compare one change at a time. Alternate baseline and candidate runs with identical build flags, payloads and offered load. Measure setup separately and check the received bytes and digest. For UDP, count sequence numbers at both endpoints. Profile separately.

Save each matched round as `baseline,candidate` in throughput units without a header. Run [the paired analysis](../crates/wind-test/benches/paired.py) with `python3 crates/wind-test/benches/paired.py < rounds.csv`.
