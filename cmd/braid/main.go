package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"

	"capsulebraid/wire"
)

type app struct {
	out io.Writer
	err io.Writer
}

type outputError struct {
	Code   wire.Code `json:"code"`
	Detail string    `json:"detail"`
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	a := app{out: os.Stdout, err: os.Stderr}
	os.Exit(a.run(ctx, os.Args[1:]))
}

func (a app) run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		a.usage()
		return 64
	}
	command := args[0]
	if command == "help" || command == "-h" || command == "--help" {
		a.usage()
		return 0
	}
	var code int
	var err error
	switch command {
	case "pack", "measure":
		code, err = a.capture(ctx, command, args[1:])
	case "survey":
		code, err = a.survey(ctx, args[1:])
	case "trace":
		code, err = a.trace(ctx, args[1:])
	case "decode":
		code, err = a.decode(ctx, args[1:])
	case "replay", "channels", "audit":
		code, err = a.replay(ctx, command, args[1:])
	default:
		fmt.Fprintf(a.err, "unknown command %q\n", command)
		a.usage()
		return 64
	}
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		_ = json.NewEncoder(a.err).Encode(outputError{
			Code:   wire.ErrorCode(err, "operation_failed"),
			Detail: wire.ErrorDetail(err),
		})
		return 1
	}
	return code
}

func (a app) usage() {
	fmt.Fprintln(a.err, "Usage: braid <pack|measure|survey|decode|replay|channels|audit|trace> [flags] file")
	fmt.Fprintln(a.err, "Run braid <command> -h for its flags.")
}

func (a app) flags(command string) *flag.FlagSet {
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(a.err)
	fs.Usage = func() {
		fmt.Fprintf(a.err, "Usage: braid %s [flags] file\n", command)
		fs.PrintDefaults()
	}
	return fs
}

func fileArg(fs *flag.FlagSet, args []string) (string, error) {
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if fs.NArg() != 1 {
		return "", fmt.Errorf("provide one input file")
	}
	return fs.Arg(0), nil
}

func bindLimits(fs *flag.FlagSet) *wire.Limits {
	l := wire.DefaultLimits()
	fs.Int64Var(&l.InputBytes, "input-bytes", l.InputBytes, "maximum capture file bytes")
	fs.Int64Var(&l.ResyncBytes, "resync-bytes", l.ResyncBytes, "maximum bytes searched for recovered block boundaries")
	fs.IntVar(&l.Blocks, "blocks", l.Blocks, "maximum blocks processed")
	fs.IntVar(&l.Fragments, "fragments-max", l.Fragments, "maximum fragments processed")
	fs.IntVar(&l.RecordBytes, "record-bytes", l.RecordBytes, "maximum logical record bytes")
	fs.IntVar(&l.ActiveRecords, "active-records", l.ActiveRecords, "maximum simultaneous partial records")
	fs.Int64Var(&l.ActiveBytes, "active-bytes", l.ActiveBytes, "maximum reserved logical assembly bytes")
	fs.IntVar(&l.Streams, "streams-max", l.Streams, "maximum logical streams")
	fs.IntVar(&l.Clocks, "clocks", l.Clocks, "maximum clock bindings in each clock budget")
	fs.IntVar(&l.Depth, "depth", l.Depth, "maximum nested group depth")
	fs.IntVar(&l.Items, "items", l.Items, "maximum nested items processed")
	fs.IntVar(&l.Samples, "samples", l.Samples, "maximum delivered samples")
	fs.IntVar(&l.ExpandedBytes, "expanded-bytes", l.ExpandedBytes, "maximum decompressed bytes of one compressed group")
	fs.IntVar(&l.Issues, "issues", l.Issues, "maximum visible nonterminal issues per stage")
	return &l
}

func exitFor(stopped bool) int {
	if stopped {
		return 2
	}
	return 0
}
