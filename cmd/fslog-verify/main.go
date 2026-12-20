package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"fslog/pkg/fslog"
	"fslog/pkg/witness"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	sub := os.Args[1]
	switch sub {
	case "verify":
		os.Exit(runVerify(os.Args[2:]))
	case "query":
		os.Exit(runQuery(os.Args[2:]))
	case "-h", "--help", "help":
		usage()
		os.Exit(0)
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", sub)
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `fslog-verify — Hardened Offline Verifier & Query CLI (Invariants I1–I5)

Usage:
  fslog-verify verify --dir <log_dir> --genesis <genesis.json> [--witness <witness.jsonl>] [--grace <epochs>] [--now <RFC3339|unix_ns>] [--json]
  fslog-verify query  --dir <log_dir> --genesis <genesis.json> [--witness <witness.jsonl>] [--contains <substr>] [--epoch <n>]

Notes on Archival Verification:
  - Without --grace, staleness checks are disabled so historical archives verify cleanly.
  - With --grace <N>, staleness is checked against --now (defaults to current system time);
    pass --now <archive_time> when checking staleness on an archived snapshot.`)
}

func runVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	dir := fs.String("dir", "", "Path to log directory containing seg-*.jsonl")
	genesisPath := fs.String("genesis", "", "Path to secret genesis.json held by verifier V")
	witnessPath := fs.String("witness", "", "Optional path to append-only witness JSONL file")
	grace := fs.Int64("grace", -1, "Optional staleness grace in epochs (>= 0 activates staleness check)")
	nowStr := fs.String("now", "", "Optional reference time (RFC3339 or Unix nanoseconds) when --grace is set")
	jsonOut := fs.Bool("json", false, "Output structured JSON report/error")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" || *genesisPath == "" {
		fmt.Fprintln(os.Stderr, "error: --dir and --genesis are required")
		return 2
	}

	opts, err := buildVerifyOptions(*dir, *genesisPath, *witnessPath, *grace, *nowStr)
	if err != nil {
		emitError(*jsonOut, err)
		return 1
	}

	report, err := fslog.Verify(opts)
	if err != nil {
		emitError(*jsonOut, err)
		return 1
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"status": "OK",
			"report": report,
		})
	} else {
		fmt.Printf("OK log_id=%s segments=%d entries=%d seals=%d last_sealed_epoch=%d last_seq=%d witness_anchors=%d\n",
			report.LogID, report.Segments, report.Entries, report.EpochSeals,
			report.LastSealedEpoch, report.LastSeq, report.WitnessAnchors)
	}
	return 0
}

func runQuery(args []string) int {
	fs := flag.NewFlagSet("query", flag.ContinueOnError)
	dir := fs.String("dir", "", "Path to log directory containing seg-*.jsonl")
	genesisPath := fs.String("genesis", "", "Path to secret genesis.json held by verifier V")
	witnessPath := fs.String("witness", "", "Optional path to append-only witness JSONL file")
	grace := fs.Int64("grace", -1, "Optional staleness grace in epochs")
	nowStr := fs.String("now", "", "Optional reference time when --grace is set")
	contains := fs.String("contains", "", "Filter entries whose raw payload contains substring")
	epochFilter := fs.Int64("epoch", -1, "Filter entries matching exact epoch (>= 0)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" || *genesisPath == "" {
		fmt.Fprintln(os.Stderr, "error: --dir and --genesis are required")
		return 2
	}

	opts, err := buildVerifyOptions(*dir, *genesisPath, *witnessPath, *grace, *nowStr)
	if err != nil {
		emitError(false, err)
		return 1
	}

	filter := func(e *fslog.EntryRecord) bool {
		if *epochFilter >= 0 && e.Epoch != *epochFilter {
			return false
		}
		if *contains != "" && !strings.Contains(string(e.Payload), *contains) {
			return false
		}
		return true
	}

	_, entries, err := fslog.VerifyAndQuery(opts, filter)
	if err != nil {
		emitError(false, err)
		return 1
	}
	enc := json.NewEncoder(os.Stdout)
	for _, e := range entries {
		_ = enc.Encode(e)
	}
	return 0
}

func buildVerifyOptions(dir, genesisPath, witnessPath string, grace int64, nowStr string) (fslog.VerifyOptions, error) {
	g, err := fslog.LoadGenesis(genesisPath)
	if err != nil {
		return fslog.VerifyOptions{}, err
	}
	opts := fslog.VerifyOptions{
		Dir:     dir,
		Genesis: g,
	}
	if witnessPath != "" {
		fw, err := witness.OpenFileWitnessReadOnly(witnessPath)
		if err != nil {
			return fslog.VerifyOptions{}, err
		}
		opts.Witness = fw
	}
	if grace >= 0 {
		v := grace
		opts.GraceEpochs = &v
	}
	if nowStr != "" {
		t, err := parseTimeFlag(nowStr)
		if err != nil {
			return fslog.VerifyOptions{}, fmt.Errorf("invalid --now value %q: %w", nowStr, err)
		}
		opts.Now = t
	}
	return opts, nil
}

func parseTimeFlag(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	var ns int64
	if _, err := fmt.Sscanf(s, "%d", &ns); err == nil && ns > 0 {
		return time.Unix(0, ns).UTC(), nil
	}
	return time.Time{}, errors.New("expected RFC3339 timestamp or positive Unix nanoseconds")
}

func emitError(asJSON bool, err error) {
	var ve *fslog.VerifyError
	if asJSON {
		payload := map[string]any{
			"status": "REJECT",
			"error":  err.Error(),
		}
		if errors.As(err, &ve) {
			payload["verify_error"] = ve
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(payload)
		return
	}
	fmt.Fprintf(os.Stderr, "REJECT: %v\n", err)
}
