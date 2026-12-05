# Measuring proxy hot paths

1. Fix the build flags, payload and offered load. Measure the direct path and the baseline proxy. Time connection setup separately from upload and download. Verify the byte count and SHA-256 digest at the receiver.
2. Alternate baseline and candidate runs. If both endpoints change, test each endpoint alone and then both together. Record throughput and CPU time for each process. For UDP, use sequence numbers to count packets sent, packets reaching the target and replies received.
3. Measure throughput with uninstrumented binaries. Use a separate profiling build to identify where time goes, including stream I/O, lock contention and waits for socket readiness.
4. Change one variable and repeat the same workload. Report the geometric mean of paired throughput ratios and a 95% confidence interval obtained by resampling whole rounds. Keep the raw samples.
