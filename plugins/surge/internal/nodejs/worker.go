//go:build linux && surge_nodejs

// SPDX-License-Identifier: AGPL-3.0-only

package nodejs

import (
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"time"
	"unsafe"

	"github.com/daeuniverse/dae/plugins/surge/internal/processgroup"
)

//go:embed worker.js
var workerSource string

const (
	workerScriptCacheMaxEntries = 256
	workerScriptCacheMaxBytes   = 16 << 20
	coalesceWriteThreshold      = 64 << 10

	// Wire tags for Go -> Worker binary frames. Regular JSON commands start with '{'.
	wireReqContext = 0x00
	wireReqRun     = 0x01
	wireReqReply   = 0x02

	// Wire tags for Worker -> Go binary frames. Regular JSON responses start with '{'.
	wireRespDone    = 0x00
	wireRespHostBin = 0x01
	wireRespOK      = 0x02

	// Flags byte in wireReqReply.
	replyFlagBytes  = 1 << 0
	replyFlagDone   = 1 << 1
	replyFlagString = 1 << 2
)

type cachedScript struct {
	key      [32]byte
	id       uint64
	size     int
	lastUsed uint64
}

type worker struct {
	*processgroup.Process
	maxFrame     uint32
	stderr       workerLog
	idleSince    time.Time
	retiring     bool // Protected by the pool lock; still occupies worker capacity.
	memory       memorySample
	scripts      map[[32]byte]*cachedScript
	scriptBytes  int
	scriptClock  uint64
	nextScriptID uint64
	writeBuf     []byte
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

// resolveScript maps source to a per-worker cached script ID. When cached is
// true, the worker already holds the compiled vm.Script and source need not be
// sent again. Mirrors worker.js's exact 256-entry / 16 MiB LRU eviction policy.
func (w *worker) resolveScript(source string) (id uint64, cached bool) {
	if len(source) == 0 || len(source) > workerScriptCacheMaxBytes {
		return 0, false
	}
	key := sha256.Sum256(unsafe.Slice(unsafe.StringData(source), len(source)))
	if w.scripts == nil {
		w.scripts = make(map[[32]byte]*cachedScript)
	}
	if entry := w.scripts[key]; entry != nil {
		w.scriptClock++
		entry.lastUsed = w.scriptClock
		return entry.id, true
	}
	for w.scriptBytes+len(source) > workerScriptCacheMaxBytes || len(w.scripts) >= workerScriptCacheMaxEntries {
		var oldest *cachedScript
		for _, candidate := range w.scripts {
			if oldest == nil || candidate.lastUsed < oldest.lastUsed {
				oldest = candidate
			}
		}
		if oldest == nil {
			break
		}
		delete(w.scripts, oldest.key)
		w.scriptBytes -= oldest.size
	}
	w.nextScriptID++
	w.scriptClock++
	entry := &cachedScript{key: key, id: w.nextScriptID, size: len(source), lastUsed: w.scriptClock}
	w.scripts[key] = entry
	w.scriptBytes += len(source)
	return entry.id, false
}

type command struct {
	Op           string            `json:"op"`
	Text         string            `json:"text,omitempty"`
	Features     map[string]string `json:"features,omitempty"`
	ID           int               `json:"id,omitzero"`
	Value        any               `json:"value"`
	Error        string            `json:"error,omitempty"`
	Done         bool              `json:"done,omitzero"`
	InputJSON    []byte            `json:"-"`
	RequestBody  []byte            `json:"-"`
	ResponseBody []byte            `json:"-"`
	RawBytes     []byte            `json:"-"`
	RawReply     bool              `json:"-"`
	RawReplyBin  bool              `json:"-"`
	RawReplyStr  bool              `json:"-"`
}

type response struct {
	Kind  string   `json:"kind"`
	Args  []string `json:"args"`
	Bin   []byte   `json:"-"`
	Error string   `json:"error"`
}

func unsafeStringBytes(s string) []byte {
	return unsafe.Slice(unsafe.StringData(s), len(s))
}

func (w *worker) write(value command) error {
	switch {
	case value.Op == "context":
		size := uint64(len(value.InputJSON)) + 1
		if size > uint64(w.maxFrame) {
			return errors.New("nodejs: message exceeds protocol limit")
		}
		var header [5]byte
		binary.BigEndian.PutUint32(header[:4], uint32(size))
		header[4] = wireReqContext
		return w.writeChunks(header[:], value.InputJSON)

	case value.Op == "run":
		scriptID, cached := w.resolveScript(value.Text)
		if cached {
			value.Text = ""
		}
		// [4B total][1B tag=0x01][8B scriptID][4B srcLen][4B inLen][4B reqLen][4B respLen][src][in][req][resp]
		size := uint64(1+8+4+4+4+4) + uint64(len(value.Text)) + uint64(len(value.InputJSON)) + uint64(len(value.RequestBody)) + uint64(len(value.ResponseBody))
		if size > uint64(w.maxFrame) {
			return errors.New("nodejs: message exceeds protocol limit")
		}
		var header [29]byte
		binary.BigEndian.PutUint32(header[0:4], uint32(size))
		header[4] = wireReqRun
		binary.BigEndian.PutUint64(header[5:13], scriptID)
		binary.BigEndian.PutUint32(header[13:17], uint32(len(value.Text)))
		binary.BigEndian.PutUint32(header[17:21], uint32(len(value.InputJSON)))
		binary.BigEndian.PutUint32(header[21:25], uint32(len(value.RequestBody)))
		binary.BigEndian.PutUint32(header[25:29], uint32(len(value.ResponseBody)))
		return w.writeChunks(header[:], unsafeStringBytes(value.Text), value.InputJSON, value.RequestBody, value.ResponseBody)

	case value.RawReply:
		var flags byte
		var payload []byte
		if value.RawReplyStr {
			flags |= replyFlagString
			payload = unsafeStringBytes(value.Text)
		} else if value.RawReplyBin {
			flags |= replyFlagBytes
			payload = value.RawBytes
		}
		if value.Done {
			flags |= replyFlagDone
		}
		size := uint64(2) + uint64(len(payload))
		if size > uint64(w.maxFrame) {
			return errors.New("nodejs: message exceeds protocol limit")
		}
		var header [6]byte
		binary.BigEndian.PutUint32(header[:4], uint32(size))
		header[4] = wireReqReply
		header[5] = flags
		return w.writeChunks(header[:], payload)
	}

	data, err := json.Marshal(value, jsontext.AllowInvalidUTF8(true))
	if err != nil {
		return err
	}
	size := uint64(len(data))
	if size > uint64(w.maxFrame) {
		return errors.New("nodejs: message exceeds protocol limit")
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(size))
	return w.writeChunks(header[:], data)
}

func (w *worker) appendWriteBuf(buf, chunk []byte) []byte {
	needed := len(buf) + len(chunk)
	if cap(buf) < needed {
		nextCap := min(max(needed, cap(buf)*2), coalesceWriteThreshold)
		grown := make([]byte, len(buf), nextCap)
		copy(grown, buf)
		buf = grown
	}
	return append(buf, chunk...)
}

// writeChunks coalesces small adjacent slices into w.writeBuf (strictly capped
// at coalesceWriteThreshold) and writes large slices directly to the worker
// pipe so a long-lived worker never retains multi-megabyte write buffers.
func (w *worker) writeChunks(chunks ...[]byte) error {
	buf := w.writeBuf[:0]
	for _, chunk := range chunks {
		if len(chunk) == 0 {
			continue
		}
		if len(buf)+len(chunk) <= coalesceWriteThreshold {
			buf = w.appendWriteBuf(buf, chunk)
			continue
		}
		if len(buf) > 0 {
			w.writeBuf = buf
			if _, err := w.Input.Write(buf); err != nil {
				return err
			}
			buf = w.writeBuf[:0]
		}
		if len(chunk) <= coalesceWriteThreshold {
			buf = w.appendWriteBuf(buf, chunk)
			continue
		}
		if _, err := w.Input.Write(chunk); err != nil {
			return err
		}
	}
	if len(buf) > 0 {
		w.writeBuf = buf
		if _, err := w.Input.Write(buf); err != nil {
			return err
		}
	}
	return nil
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
	switch data[0] {
	case wireRespOK:
		return response{Kind: "ok"}, nil
	case wireRespDone:
		// A raw done frame has already passed the worker's host argument checks.
		return response{Kind: "host", Args: []string{"done", string(data[1:])}}, nil
	case wireRespHostBin:
		if len(data) < 5 {
			return response{}, errors.New("nodejs: invalid binary host frame")
		}
		argsLen := binary.BigEndian.Uint32(data[1:5])
		if uint64(5)+uint64(argsLen) > uint64(len(data)) {
			return response{}, errors.New("nodejs: truncated binary host frame")
		}
		var args []string
		if err := json.Unmarshal(data[5:5+argsLen], &args, jsontext.AllowInvalidUTF8(true)); err != nil {
			return response{}, err
		}
		var bin []byte
		if 5+argsLen < uint32(len(data)) {
			bin = data[5+argsLen:]
		}
		return response{Kind: "host_bin", Args: args, Bin: bin}, nil
	}
	var result response
	err := json.Unmarshal(data, &result, jsontext.AllowInvalidUTF8(true))
	return result, err
}
