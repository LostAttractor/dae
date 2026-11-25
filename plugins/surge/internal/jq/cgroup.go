// SPDX-License-Identifier: AGPL-3.0-only

package jq

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/daeuniverse/dae/plugins/surge/internal/processgroup"
)

const (
	WorkerMemory = 128 << 20
	MaxWorkers   = 4
	PoolMemory   = WorkerMemory * MaxWorkers
)

// Run refuses an internal entry point that was not started inside a hard limit.
func Run(input io.Reader, output io.Writer) error {
	_, path, err := processgroup.Current()
	if err != nil {
		return err
	}
	if err := checkWorkerMemoryLimit(path, "/proc"); err != nil {
		return err
	}
	return Serve(input, output)
}

func checkWorkerMemoryLimit(path, procDir string) error {
	memory, err := os.ReadFile(filepath.Join(path, "memory.max"))
	if err != nil {
		return err
	}
	limit, err := strconv.ParseInt(strings.TrimSpace(string(memory)), 10, 64)
	if err != nil || limit <= 0 || limit > WorkerMemory {
		return ErrUnavailable
	}
	swap, err := os.ReadFile(filepath.Join(path, "memory.swap.max"))
	if errors.Is(err, os.ErrNotExist) {
		// A kernel with swap but no cgroup swap accounting cannot enforce jq's zero-swap limit.
		if _, err := os.Stat(filepath.Join(procDir, "swaps")); errors.Is(err, os.ErrNotExist) {
			// A PID-only proc mount also hides swaps. Require visible system-wide proc entries.
			_, err = os.Stat(filepath.Join(procDir, "meminfo"))
			return err
		} else if err != nil {
			return err
		}
		return ErrUnavailable
	}
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(swap)) != "0" {
		return ErrUnavailable
	}
	return nil
}
