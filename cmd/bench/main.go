package main

import (
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"fslog/baselines"
	"fslog/baselines/hashchain"
	"fslog/baselines/statichmac"
	"fslog/pkg/fslog"
)

type MachineSpec struct {
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	GoVersion string `json:"go_version"`
	NumCPU    int    `json:"num_cpu"`
	CPUModel  string `json:"cpu_model"`
	RAMGB     string `json:"ram_gb"`
	Timestamp string `json:"timestamp"`
}

type StatSummary struct {
	Runs   int     `json:"runs"`
	Mean   float64 `json:"mean"`
	StdDev float64 `json:"stddev"`
	CI95   float64 `json:"ci95"`
	Min    float64 `json:"min"`
	Max    float64 `json:"max"`
}

type ThroughputRow struct {
	Variant       string      `json:"variant"`
	Writers       int         `json:"writers"`
	SyncMode      string      `json:"sync_mode"`
	PersistEveryN int         `json:"persist_every_n"`
	EntriesPerRun int         `json:"entries_per_run"`
	EntriesPerSec StatSummary `json:"entries_per_sec"`
}

type StorageReport struct {
	PayloadBytes           int   `json:"payload_bytes"`
	OursEntryLineBytes     int   `json:"ours_entry_line_bytes"`
	OursEntryOverheadBytes int   `json:"ours_entry_overhead_bytes"`
	OursEpochSealBytes     int   `json:"ours_epoch_seal_bytes"`
	OursSegHeaderBytes     int   `json:"ours_seg_header_bytes"`
	OursSegCloseBytes      int   `json:"ours_seg_close_bytes"`
	OursSegPairBytes       int   `json:"ours_seg_pair_bytes"`
	B1EntryLineBytes       int   `json:"b1_entry_line_bytes"`
	B2EntryLineBytes       int   `json:"b2_entry_line_bytes"`
	OneYearEmptySealBytes  int64 `json:"one_year_empty_seals_bytes_15m"`
}

type VerifyRow struct {
	Entries       int         `json:"entries"`
	Segments      int         `json:"segments"`
	EpochSeals    int64       `json:"epoch_seals"`
	VerifyMs      StatSummary `json:"verify_ms"`
	EntriesPerSec StatSummary `json:"entries_per_sec"`
}

type ReplayReport struct {
	EpochDuration string      `json:"epoch_duration"`
	Epochs        int         `json:"epochs"`
	ReplayMs      StatSummary `json:"replay_ms"`
	NsPerEpoch    StatSummary `json:"ns_per_epoch"`
}

type BenchmarkOutput struct {
	Machine    MachineSpec     `json:"machine"`
	Throughput []ThroughputRow `json:"throughput"`
	Storage    StorageReport   `json:"storage"`
	Verify     []VerifyRow     `json:"verify"`
	Replay1Yr  ReplayReport    `json:"replay_1yr"`
}

var benchPayload = json.RawMessage(`{"actor":"svc-payments","action":"approve_transfer","account_id":"ACC-00019482","amount_idr":2500000,"status":"OK"}`)

func main() {
	runs := flag.Int("runs", 10, "Number of independent measurement runs (>= 10 recommended)")
	outDir := flag.String("out", "./results", "Output directory for benchmarks.{json,csv,md}")
	fastN := flag.Int("fast-n", 2000, "Entries per run for SyncNone and SyncEpoch")
	syncN := flag.Int("sync-n", 128, "Entries per run for SyncEveryEntry")
	flag.Parse()

	if *runs < 2 {
		fmt.Fprintln(os.Stderr, "runs must be >= 2")
		os.Exit(2)
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir %s: %v\n", *outDir, err)
		os.Exit(1)
	}

	spec := collectMachineSpec()
	fmt.Printf("Running fslog benchmarks (%d runs/config) on %s/%s (%s, %d CPUs, RAM=%s)\n",
		*runs, spec.OS, spec.Arch, spec.CPUModel, spec.NumCPU, spec.RAMGB)

	out := BenchmarkOutput{
		Machine: spec,
	}

	// 1. Write throughput & PersistEveryN tradeoff.
	fmt.Println("[1/4] Measuring write throughput (B1, B2, Ours x SyncMode x PersistEveryN x Writers)...")
	out.Throughput = runThroughputBenchmarks(*runs, *fastN, *syncN)

	// 2. Storage overhead.
	fmt.Println("[2/4] Measuring storage overhead...")
	out.Storage = measureStorageOverhead()

	// 3. Full verification time vs log size (1k, 10k, 100k).
	fmt.Println("[3/4] Measuring full verification time (1k, 10k, 100k entries)...")
	out.Verify = runVerifyBenchmarks(*runs)

	// 4. 1-year epoch-chain replay (Delta = 15m -> 35,040 epochs).
	fmt.Println("[4/4] Measuring 1-year epoch-chain replay (Delta=15m, 35,040 epochs)...")
	out.Replay1Yr = runOneYearReplay(*runs)

	writeJSON(filepath.Join(*outDir, "benchmarks.json"), out)
	writeCSV(filepath.Join(*outDir, "benchmarks.csv"), out)
	writeMarkdown(filepath.Join(*outDir, "benchmarks.md"), out)

	fmt.Printf("Done. Results written to %s/benchmarks.{json,csv,md}\n", *outDir)
}

func runThroughputBenchmarks(runs, fastN, syncN int) []ThroughputRow {
	var rows []ThroughputRow

	type spec struct {
		variant       string
		writers       int
		syncMode      fslog.SyncMode
		persistEveryN int
		entries       int
	}

	configs := []spec{
		// Baselines B1 & B2 (N=1 and N=4, SyncNone & SyncEveryEntry)
		{"B1_HashChain", 1, fslog.SyncNone, 0, fastN},
		{"B1_HashChain", 4, fslog.SyncNone, 0, fastN},
		{"B1_HashChain", 1, fslog.SyncEveryEntry, 0, syncN},
		{"B1_HashChain", 4, fslog.SyncEveryEntry, 0, syncN},
		{"B2_StaticHMAC", 1, fslog.SyncNone, 0, fastN},
		{"B2_StaticHMAC", 4, fslog.SyncNone, 0, fastN},
		{"B2_StaticHMAC", 1, fslog.SyncEveryEntry, 0, syncN},
		{"B2_StaticHMAC", 4, fslog.SyncEveryEntry, 0, syncN},
		// Ours (fslog) across SyncNone, SyncEpoch, SyncEveryEntry (PersistEveryN=1 vs 64)
		{"Ours_fslog", 1, fslog.SyncNone, 64, fastN},
		{"Ours_fslog", 4, fslog.SyncNone, 64, fastN},
		{"Ours_fslog", 1, fslog.SyncEpoch, 64, fastN},
		{"Ours_fslog", 4, fslog.SyncEpoch, 64, fastN},
		{"Ours_fslog", 1, fslog.SyncEveryEntry, 1, syncN},
		{"Ours_fslog", 4, fslog.SyncEveryEntry, 1, syncN},
		{"Ours_fslog", 1, fslog.SyncEveryEntry, 64, syncN},
		{"Ours_fslog", 4, fslog.SyncEveryEntry, 64, syncN},
	}

	for _, c := range configs {
		// Warm-up run.
		_ = execThroughputOnce(c.variant, c.writers, c.syncMode, c.persistEveryN, minInt(c.entries, 64))

		samples := make([]float64, 0, runs)
		for r := 0; r < runs; r++ {
			eps := execThroughputOnce(c.variant, c.writers, c.syncMode, c.persistEveryN, c.entries)
			samples = append(samples, eps)
		}
		st := summarize(samples)
		fmt.Printf("  %-14s W=%d %-14s P=%-2d -> %10.1f ± %8.1f entries/s\n",
			c.variant, c.writers, c.syncMode.String(), c.persistEveryN, st.Mean, st.CI95)
		rows = append(rows, ThroughputRow{
			Variant:       c.variant,
			Writers:       c.writers,
			SyncMode:      c.syncMode.String(),
			PersistEveryN: c.persistEveryN,
			EntriesPerRun: c.entries,
			EntriesPerSec: st,
		})
	}
	return rows
}

func execThroughputOnce(variant string, writers int, syncMode fslog.SyncMode, persistEveryN int, totalEntries int) float64 {
	dir, err := os.MkdirTemp("", "fslog-bench-*")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)

	t0 := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	clk := fslog.NewFakeClock(t0)

	var appendFn func() error
	var closeFn func() error

	switch variant {
	case "B1_HashChain":
		lg, err := hashchain.New(baselines.Config{Dir: dir, SyncMode: syncMode, Clock: clk})
		if err != nil {
			panic(err)
		}
		appendFn = func() error {
			clk.Advance(time.Microsecond)
			_, err := lg.Append(benchPayload)
			return err
		}
		closeFn = lg.Close
	case "B2_StaticHMAC":
		lg, _, err := statichmac.New(baselines.Config{Dir: dir, SyncMode: syncMode, Clock: clk}, nil)
		if err != nil {
			panic(err)
		}
		appendFn = func() error {
			clk.Advance(time.Microsecond)
			_, err := lg.Append(benchPayload)
			return err
		}
		closeFn = lg.Close
	case "Ours_fslog":
		// For SyncEpoch, use a short epoch duration (250µs) so each 2,000-entry run (1µs/entry)
		// genuinely crosses ~8 epoch boundaries and exercises EPOCH_SEAL + state.json fsyncs.
		epochDur := 15 * time.Minute
		if syncMode == fslog.SyncEpoch {
			epochDur = 250 * time.Microsecond
		}
		g, err := fslog.NewGenesis("bench-log", t0, epochDur)
		if err != nil {
			panic(err)
		}
		lg, err := fslog.Init(fslog.Config{
			Dir:           dir,
			SyncMode:      syncMode,
			PersistEveryN: persistEveryN,
			Clock:         clk,
		}, g)
		if err != nil {
			panic(err)
		}
		appendFn = func() error {
			clk.Advance(time.Microsecond)
			_, err := lg.Append(benchPayload)
			return err
		}
		closeFn = lg.Close
	default:
		panic("unknown variant " + variant)
	}

	perWriter := totalEntries / writers
	rem := totalEntries % writers

	start := time.Now()
	if writers == 1 {
		for i := 0; i < totalEntries; i++ {
			if err := appendFn(); err != nil {
				panic(err)
			}
		}
	} else {
		var wg sync.WaitGroup
		for w := 0; w < writers; w++ {
			n := perWriter
			if w < rem {
				n++
			}
			wg.Add(1)
			go func(count int) {
				defer wg.Done()
				for i := 0; i < count; i++ {
					if err := appendFn(); err != nil {
						panic(err)
					}
				}
			}(n)
		}
		wg.Wait()
	}
	elapsed := time.Since(start)
	if err := closeFn(); err != nil {
		panic(err)
	}
	return float64(totalEntries) / elapsed.Seconds()
}

func measureStorageOverhead() StorageReport {
	dir, err := os.MkdirTemp("", "fslog-storage-*")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)

	t0 := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	clk := fslog.NewFakeClock(t0)
	g, err := fslog.NewGenesis("bench-log", t0, 15*time.Minute)
	if err != nil {
		panic(err)
	}
	oursDir := filepath.Join(dir, "ours")
	lg, err := fslog.Init(fslog.Config{Dir: oursDir, SyncMode: fslog.SyncNone, Clock: clk}, g)
	if err != nil {
		panic(err)
	}
	clk.Advance(time.Second)
	_, _ = lg.Append(benchPayload)
	clk.Advance(15 * time.Minute)
	_ = lg.AdvanceToNow()
	_ = lg.Close()

	rawOurs, _ := os.ReadFile(filepath.Join(oursDir, fslog.SegmentFilename(0)))
	var hdrLen, entryLen, sealLen, closeLen int
	for _, ln := range strings.Split(strings.TrimSpace(string(rawOurs)), "\n") {
		lineBytes := len(ln) + 1 // including '\n'
		var peek struct {
			Type string `json:"type"`
		}
		_ = json.Unmarshal([]byte(ln), &peek)
		switch peek.Type {
		case fslog.TypeSegmentHeader:
			hdrLen = lineBytes
		case fslog.TypeEntry:
			entryLen = lineBytes
		case fslog.TypeEpochSeal:
			sealLen = lineBytes
		case fslog.TypeSegmentClose:
			closeLen = lineBytes
		}
	}

	b1Dir := filepath.Join(dir, "b1")
	b1, _ := hashchain.New(baselines.Config{Dir: b1Dir, SyncMode: fslog.SyncNone, Clock: clk})
	_, _ = b1.Append(benchPayload)
	_ = b1.Close()
	rawB1, _ := os.ReadFile(filepath.Join(b1Dir, baselines.SegmentFilename(0)))

	b2Dir := filepath.Join(dir, "b2")
	b2, _, _ := statichmac.New(baselines.Config{Dir: b2Dir, SyncMode: fslog.SyncNone, Clock: clk}, nil)
	_, _ = b2.Append(benchPayload)
	_ = b2.Close()
	rawB2, _ := os.ReadFile(filepath.Join(b2Dir, baselines.SegmentFilename(0)))

	const epochsPerYear15m = 35040
	return StorageReport{
		PayloadBytes:           len(benchPayload),
		OursEntryLineBytes:     entryLen,
		OursEntryOverheadBytes: entryLen - len(benchPayload),
		OursEpochSealBytes:     sealLen,
		OursSegHeaderBytes:     hdrLen,
		OursSegCloseBytes:      closeLen,
		OursSegPairBytes:       hdrLen + closeLen,
		B1EntryLineBytes:       len(rawB1),
		B2EntryLineBytes:       len(rawB2),
		OneYearEmptySealBytes:  int64(sealLen) * epochsPerYear15m,
	}
}

func runVerifyBenchmarks(runs int) []VerifyRow {
	sizes := []int{1_000, 10_000, 100_000}
	var rows []VerifyRow

	for _, n := range sizes {
		dir, err := os.MkdirTemp("", "fslog-vfy-*")
		if err != nil {
			panic(err)
		}
		t0 := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
		delta := 15 * time.Minute
		clk := fslog.NewFakeClock(t0)
		g, err := fslog.NewGenesis("verify-bench", t0, delta)
		if err != nil {
			panic(err)
		}
		// Rotate every 10,000 entries (or 500 for 1,000-entry log) and cross multiple epochs.
		rotEvery := int64(10_000)
		if n == 1_000 {
			rotEvery = 500
		}
		lg, err := fslog.Init(fslog.Config{
			Dir:               dir,
			SyncMode:          fslog.SyncNone,
			PersistEveryN:     1000,
			MaxSegmentEntries: rotEvery,
			Clock:             clk,
		}, g)
		if err != nil {
			panic(err)
		}
		epochStep := n / 10
		if epochStep < 1 {
			epochStep = 1
		}
		for i := 0; i < n; i++ {
			if i > 0 && i%epochStep == 0 {
				clk.Advance(delta)
			} else {
				clk.Advance(time.Millisecond)
			}
			if _, err := lg.Append(benchPayload); err != nil {
				panic(err)
			}
		}
		if err := lg.Close(); err != nil {
			panic(err)
		}

		// Warm-up verify.
		rep, err := fslog.Verify(fslog.VerifyOptions{Dir: dir, Genesis: g})
		if err != nil {
			panic(err)
		}

		msSamples := make([]float64, 0, runs)
		epsSamples := make([]float64, 0, runs)
		for r := 0; r < runs; r++ {
			start := time.Now()
			if _, err := fslog.Verify(fslog.VerifyOptions{Dir: dir, Genesis: g}); err != nil {
				panic(err)
			}
			el := time.Since(start)
			msSamples = append(msSamples, float64(el.Microseconds())/1000.0)
			epsSamples = append(epsSamples, float64(n)/el.Seconds())
		}
		msStat := summarize(msSamples)
		epsStat := summarize(epsSamples)
		fmt.Printf("  Verify %7d entries (%2d segs, %2d seals) -> %8.2f ± %6.2f ms (%9.0f entries/s)\n",
			n, rep.Segments, rep.EpochSeals, msStat.Mean, msStat.CI95, epsStat.Mean)
		rows = append(rows, VerifyRow{
			Entries:       n,
			Segments:      rep.Segments,
			EpochSeals:    rep.EpochSeals,
			VerifyMs:      msStat,
			EntriesPerSec: epsStat,
		})
		_ = os.RemoveAll(dir)
	}
	return rows
}

func runOneYearReplay(runs int) ReplayReport {
	const epochs = 35_040 // 365 days * 24h * 4 (Delta = 15m)
	e0, err := fslog.GenerateRandomKey()
	if err != nil {
		panic(err)
	}

	replayOnce := func() time.Duration {
		cur := append([]byte(nil), e0...)
		start := time.Now()
		for e := int64(1); e <= epochs; e++ {
			next, err := fslog.DeriveNextEpochKey(cur, e)
			if err != nil {
				panic(err)
			}
			cur = next
		}
		el := time.Since(start)
		fslog.ZeroBytes(cur)
		return el
	}

	// Warm-up.
	_ = replayOnce()

	msSamples := make([]float64, 0, runs)
	nsSamples := make([]float64, 0, runs)
	for r := 0; r < runs; r++ {
		el := replayOnce()
		msSamples = append(msSamples, float64(el.Microseconds())/1000.0)
		nsSamples = append(nsSamples, float64(el.Nanoseconds())/float64(epochs))
	}
	msStat := summarize(msSamples)
	nsStat := summarize(nsSamples)
	fmt.Printf("  1-Yr Replay (35,040 epochs @ 15m) -> %6.2f ± %5.2f ms (%.1f ns/epoch)\n",
		msStat.Mean, msStat.CI95, nsStat.Mean)
	return ReplayReport{
		EpochDuration: "15m",
		Epochs:        epochs,
		ReplayMs:      msStat,
		NsPerEpoch:    nsStat,
	}
}

// Student-t two-tailed 95% critical values t_{0.975, df} for df = 1..30.
var tCrit95 = [...]float64{
	0,
	12.706205, 4.302653, 3.182446, 2.776445, 2.570582,
	2.446912, 2.364624, 2.306004, 2.262157, 2.228139,
	2.200985, 2.178813, 2.160369, 2.144787, 2.131450,
	2.119905, 2.109816, 2.100922, 2.093024, 2.085963,
	2.079614, 2.073873, 2.068658, 2.063899, 2.059539,
	2.055529, 2.051831, 2.048407, 2.045230, 2.042272,
}

func summarize(xs []float64) StatSummary {
	n := len(xs)
	if n == 0 {
		return StatSummary{}
	}
	sum := 0.0
	minV, maxV := xs[0], xs[0]
	for _, x := range xs {
		sum += x
		if x < minV {
			minV = x
		}
		if x > maxV {
			maxV = x
		}
	}
	mean := sum / float64(n)
	if n == 1 {
		return StatSummary{Runs: 1, Mean: mean, Min: minV, Max: maxV}
	}
	varSum := 0.0
	for _, x := range xs {
		d := x - mean
		varSum += d * d
	}
	sd := math.Sqrt(varSum / float64(n-1))
	df := n - 1
	tc := 1.959964
	if df < len(tCrit95) {
		tc = tCrit95[df]
	}
	ci := tc * sd / math.Sqrt(float64(n))
	return StatSummary{
		Runs:   n,
		Mean:   mean,
		StdDev: sd,
		CI95:   ci,
		Min:    minV,
		Max:    maxV,
	}
}

func collectMachineSpec() MachineSpec {
	cpuModel, ramGB := detectCPUAndRAM()
	return MachineSpec{
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
		GoVersion: runtime.Version(),
		NumCPU:    runtime.NumCPU(),
		CPUModel:  cpuModel,
		RAMGB:     ramGB,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}
}

func writeJSON(path string, out BenchmarkOutput) {
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		panic(err)
	}
	b = append(b, '\n')
	if err := os.WriteFile(path, b, 0o644); err != nil {
		panic(err)
	}
}

func writeCSV(path string, out BenchmarkOutput) {
	f, err := os.Create(path)
	if err != nil {
		panic(err)
	}
	defer f.Close()
	w := csv.NewWriter(f)
	_ = w.Write([]string{"Category", "Label", "Writers", "SyncMode", "PersistEveryN", "N", "Metric", "Mean", "CI95", "StdDev", "Min", "Max", "Runs"})
	for _, r := range out.Throughput {
		_ = w.Write([]string{
			"throughput", r.Variant, fmt.Sprintf("%d", r.Writers), r.SyncMode, fmt.Sprintf("%d", r.PersistEveryN),
			fmt.Sprintf("%d", r.EntriesPerRun), "entries/s",
			fmt.Sprintf("%.2f", r.EntriesPerSec.Mean), fmt.Sprintf("%.2f", r.EntriesPerSec.CI95),
			fmt.Sprintf("%.2f", r.EntriesPerSec.StdDev), fmt.Sprintf("%.2f", r.EntriesPerSec.Min),
			fmt.Sprintf("%.2f", r.EntriesPerSec.Max), fmt.Sprintf("%d", r.EntriesPerSec.Runs),
		})
	}
	for _, v := range out.Verify {
		_ = w.Write([]string{
			"verify", fmt.Sprintf("verify_%d", v.Entries), "1", "-", "-",
			fmt.Sprintf("%d", v.Entries), "ms",
			fmt.Sprintf("%.3f", v.VerifyMs.Mean), fmt.Sprintf("%.3f", v.VerifyMs.CI95),
			fmt.Sprintf("%.3f", v.VerifyMs.StdDev), fmt.Sprintf("%.3f", v.VerifyMs.Min),
			fmt.Sprintf("%.3f", v.VerifyMs.Max), fmt.Sprintf("%d", v.VerifyMs.Runs),
		})
	}
	_ = w.Write([]string{
		"replay_1yr", "hkdf_epoch_chain_15m", "1", "-", "-",
		fmt.Sprintf("%d", out.Replay1Yr.Epochs), "ms",
		fmt.Sprintf("%.3f", out.Replay1Yr.ReplayMs.Mean), fmt.Sprintf("%.3f", out.Replay1Yr.ReplayMs.CI95),
		fmt.Sprintf("%.3f", out.Replay1Yr.ReplayMs.StdDev), fmt.Sprintf("%.3f", out.Replay1Yr.ReplayMs.Min),
		fmt.Sprintf("%.3f", out.Replay1Yr.ReplayMs.Max), fmt.Sprintf("%d", out.Replay1Yr.ReplayMs.Runs),
	})
	w.Flush()
}

func writeMarkdown(path string, out BenchmarkOutput) {
	var sb strings.Builder
	sb.WriteString("# Statistical Benchmark Results (`fslog`)\n\n")
	sb.WriteString("## Machine Specification\n\n")
	sb.WriteString(fmt.Sprintf("- **OS / Arch:** `%s/%s`\n", out.Machine.OS, out.Machine.Arch))
	sb.WriteString(fmt.Sprintf("- **Go Version:** `%s`\n", out.Machine.GoVersion))
	sb.WriteString(fmt.Sprintf("- **CPU:** %s (%d logical CPUs)\n", out.Machine.CPUModel, out.Machine.NumCPU))
	sb.WriteString(fmt.Sprintf("- **RAM:** %s\n", out.Machine.RAMGB))
	sb.WriteString(fmt.Sprintf("- **Timestamp (UTC):** %s\n", out.Machine.Timestamp))
	sb.WriteString(fmt.Sprintf("- **Payload Size:** %d bytes\n\n", out.Storage.PayloadBytes))

	sb.WriteString("## 1. Write Throughput & `PersistEveryN` Tradeoff (Mean ± 95% Student-$t$ CI)\n\n")
	sb.WriteString("| Variant | Writers | Sync Mode | `PersistEveryN` | Entries/Run | Throughput (entries/s) | Min | Max | Runs |\n")
	sb.WriteString("|---|---:|---|---:|---:|---:|---:|---:|---:|\n")
	for _, r := range out.Throughput {
		pStr := "-"
		if r.PersistEveryN > 0 {
			pStr = fmt.Sprintf("%d", r.PersistEveryN)
		}
		sb.WriteString(fmt.Sprintf("| %s | %d | `%s` | %s | %d | **%.1f ± %.1f** | %.1f | %.1f | %d |\n",
			r.Variant, r.Writers, r.SyncMode, pStr, r.EntriesPerRun,
			r.EntriesPerSec.Mean, r.EntriesPerSec.CI95, r.EntriesPerSec.Min, r.EntriesPerSec.Max, r.EntriesPerSec.Runs))
	}
	sb.WriteString("\n> *Notes:* Under `SyncNone`, `B1`/`B2` perform zero `fsync` calls, whereas `Ours_fslog` atomically persists (`write + fsync + rename`) `state.json` every `PersistEveryN` entries to bound the forward-security checkpoint window. Under `SyncEpoch`, each 2,000-entry run crosses ~8 epoch boundaries (exercising `EPOCH_SEAL` + `state.json` `fsync`s).\n")

	sb.WriteString("\n## 2. Storage Overhead\n\n")
	sb.WriteString("| Metric | Bytes |\n|---|---:|\n")
	sb.WriteString(fmt.Sprintf("| Raw JSON payload | %d B |\n", out.Storage.PayloadBytes))
	sb.WriteString(fmt.Sprintf("| B1 (`hashchain`) entry line | %d B |\n", out.Storage.B1EntryLineBytes))
	sb.WriteString(fmt.Sprintf("| B2 (`statichmac`) entry line | %d B |\n", out.Storage.B2EntryLineBytes))
	sb.WriteString(fmt.Sprintf("| Ours (`fslog`) `ENTRY` line | %d B (+%d B crypto/metadata) |\n", out.Storage.OursEntryLineBytes, out.Storage.OursEntryOverheadBytes))
	sb.WriteString(fmt.Sprintf("| Ours `EPOCH_SEAL` line | %d B |\n", out.Storage.OursEpochSealBytes))
	sb.WriteString(fmt.Sprintf("| Ours `SEGMENT_HEADER` line | %d B |\n", out.Storage.OursSegHeaderBytes))
	sb.WriteString(fmt.Sprintf("| Ours `SEGMENT_CLOSE` line | %d B |\n", out.Storage.OursSegCloseBytes))
	sb.WriteString(fmt.Sprintf("| Ours `SEGMENT_HEADER + SEGMENT_CLOSE` pair | %d B |\n", out.Storage.OursSegPairBytes))
	sb.WriteString(fmt.Sprintf("| 1-year empty-epoch seals (`Delta = 15m`, 35,040 seals) | %d B (%.2f MiB) |\n",
		out.Storage.OneYearEmptySealBytes, float64(out.Storage.OneYearEmptySealBytes)/(1024*1024)))

	sb.WriteString("\n## 3. Full Verification Time vs. Log Size (Mean ± 95% Student-$t$ CI)\n\n")
	sb.WriteString("| Entries | Segments | Epoch Seals | Full Verify Time (ms) | Verify Throughput (entries/s) | Runs |\n")
	sb.WriteString("|---:|---:|---:|---:|---:|---:|\n")
	for _, v := range out.Verify {
		sb.WriteString(fmt.Sprintf("| %d | %d | %d | **%.2f ± %.2f** | %.0f ± %.0f | %d |\n",
			v.Entries, v.Segments, v.EpochSeals, v.VerifyMs.Mean, v.VerifyMs.CI95,
			v.EntriesPerSec.Mean, v.EntriesPerSec.CI95, v.VerifyMs.Runs))
	}

	sb.WriteString("\n## 4. 1-Year HKDF Epoch-Chain Replay (`Delta = 15m`, 35,040 Epochs)\n\n")
	sb.WriteString(fmt.Sprintf("- **Total Replay Time:** **%.2f ± %.2f ms** (over %d runs)\n",
		out.Replay1Yr.ReplayMs.Mean, out.Replay1Yr.ReplayMs.CI95, out.Replay1Yr.ReplayMs.Runs))
	sb.WriteString(fmt.Sprintf("- **Per-Epoch Derivation Cost:** **%.1f ± %.1f ns/epoch**\n",
		out.Replay1Yr.NsPerEpoch.Mean, out.Replay1Yr.NsPerEpoch.CI95))

	if err := os.WriteFile(path, []byte(sb.String()), 0o644); err != nil {
		panic(err)
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
