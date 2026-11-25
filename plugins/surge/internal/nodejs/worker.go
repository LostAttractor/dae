//go:build linux && surge_nodejs

// SPDX-License-Identifier: AGPL-3.0-only

package nodejs

import (
	_ "embed"
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"time"

	"github.com/daeuniverse/dae/plugins/surge/internal/processgroup"
)

//go:embed worker.js
var workerSource string

type worker struct {
	*processgroup.Process
	maxFrame  uint32
	stderr    workerLog
	idleSince time.Time
	retiring  bool // Protected by the pool lock; still occupies worker capacity.
	memory    memorySample
}

// Read only after Cmd.Wait has joined os/exec's copy goroutine.
type workerLog struct{ data []byte }

func (l *workerLog) Write(data []byte) (int, error) {
	l.data = append(l.data, data[:min(len(data), 4096-len(l.data))]...)
	return len(data), nil
}

// Called with the pool lock held; the group is created with the first worker.
func (p *Pool) startWorker() (*worker, error) {
	w := &worker{maxFrame: uint32(min(p.memoryLimit*6+65536, 256<<20))}
	process, err := p.startProcess(w)
	if err != nil {
		return nil, err
	}
	w.Process = process
	return w, nil
}

func (p *Pool) startProcess(w *worker) (*processgroup.Process, error) {
	if p.group == nil && p.stats.CgroupUnavailableReason == "" {
		group, err := processgroup.NewPool("nodejs", p.poolMemory)
		p.group = group
		if group == nil && errors.Is(err, processgroup.ErrUnavailable) {
			p.stats.CgroupUnavailableReason = err.Error()
		} else if err != nil {
			if group != nil {
				// A partially created group is retained only for final cleanup.
				p.groupErr = err
			}
			return nil, err
		}
	}
	if p.group != nil {
		process, err := p.group.Start(p.workerCommand(w), p.workerMemory)
		if !errors.Is(err, processgroup.ErrPlacementUnsupported) || p.stats.Started != 0 {
			return process, err
		}
		// The first launch probes atomic placement. Retire the empty pool before retrying.
		if cleanupErr := p.group.Delete(); cleanupErr != nil {
			p.groupErr = errors.Join(err, cleanupErr)
			return nil, p.groupErr
		}
		p.group = nil
		p.stats.CgroupUnavailableReason = err.Error()
	}
	return processgroup.StartProcess(p.workerCommand(w))
}

func (p *Pool) workerCommand(w *worker) *exec.Cmd {
	cmd := exec.Command(p.path, "--permission", "--no-addons", "--max-old-space-size="+strconv.FormatInt(p.memoryLimit>>20, 10), "-e", workerSource, strconv.FormatUint(uint64(w.maxFrame), 10))
	cmd.Env = []string{"LANG=C.UTF-8"}
	if zone, ok := os.LookupEnv("TZ"); ok {
		cmd.Env = append(cmd.Env, "TZ="+zone)
	}
	cmd.Stderr = &w.stderr
	return cmd
}

type command struct {
	Op        string `json:"op"`
	Text      string `json:"text,omitempty"`
	ID        int    `json:"id,omitzero"`
	Value     any    `json:"value"`
	Error     string `json:"error,omitempty"`
	InputJSON []byte `json:"-"`
}

type response struct {
	Kind  string   `json:"kind"`
	Args  []string `json:"args"`
	Error string   `json:"error"`
}

func (w *worker) write(value command) error {
	var header [5]byte
	headerLen := 4
	data := value.InputJSON
	if value.Op == "context" {
		// A leading NUL marks already encoded invocation JSON.
		headerLen++
	} else {
		var err error
		data, err = json.Marshal(value)
		if err != nil {
			return err
		}
	}
	size := uint64(len(data)) + uint64(headerLen-4)
	if size > uint64(w.maxFrame) {
		return errors.New("nodejs: message exceeds protocol limit")
	}
	binary.BigEndian.PutUint32(header[:], uint32(size))
	if _, err := w.Input.Write(header[:headerLen]); err != nil {
		return err
	}
	_, err := w.Input.Write(data)
	return err
}

func (w *worker) read() (response, error) {
	var header [4]byte
	if _, err := io.ReadFull(w.Output, header[:]); err != nil {
		return response{}, err
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || size > w.maxFrame {
		return response{}, errors.New("nodejs: invalid message length")
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(w.Output, data); err != nil {
		return response{}, err
	}
	// A raw done frame has already passed the worker's host argument checks.
	if data[0] == 0 {
		return response{Kind: "host", Args: []string{"done", string(data[1:])}}, nil
	}
	var result response
	err := json.Unmarshal(data, &result)
	return result, err
}
