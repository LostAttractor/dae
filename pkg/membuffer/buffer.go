// SPDX-License-Identifier: AGPL-3.0-only

package membuffer

import (
	"errors"
	"io"
	"math"
)

// Copy creates immutable storage from borrowed bytes. Admission happens before
// allocation; the returned view owns exactly len(data) bytes of the budget.
func Copy(data []byte, budget *Budget) (*View, error) {
	memory, err := budget.Reserve(int64(len(data)))
	if err != nil {
		return nil, err
	}
	owned := make([]byte, len(data))
	copy(owned, data)
	return newView(owned, memory, budget), nil
}

var (
	ErrTooLarge       = errors.New("buffer exceeds size limit")
	ErrInvalidLimit   = errors.New("buffer requires a positive, bounded limit")
	ErrBudgetRequired = errors.New("buffer requires an explicit memory budget")
)

// Buffer owns mutable output. Write and Read use the same growth mechanism,
// charging both arrays while reallocating. View transfers ownership to shared
// immutable storage; Close releases unfinished output. Buffer is not concurrent
// and must not be copied. Set Budget and Limit before writing, and leave them
// unchanged until View or Close.
type Buffer struct {
	Budget        *Budget
	Limit         int64
	WipeOnRelease bool // Erase owned bytes before freeing capture or replay storage.
	data          []byte
	memory        Reservation
}

func (b *Buffer) Len() int { return len(b.data) }

// Grow reserves space for n additional bytes without changing the length.
// A failed reservation leaves all current bytes and capacity intact.
func (b *Buffer) Grow(n int) error {
	if b.Limit <= 0 || b.Limit > int64(math.MaxInt) || n < 0 || int64(n) > b.Limit-int64(len(b.data)) {
		return ErrTooLarge
	}
	if b.Budget == nil {
		return ErrBudgetRequired
	}
	needed := int64(len(b.data)) + int64(n)
	capacity := int64(cap(b.data))
	if needed <= capacity {
		return nil
	}
	// Saturate doubling at Limit, including on 32-bit architectures.
	growth := min(capacity, b.Limit-capacity)
	size := min(b.Limit, max(needed, max(512, capacity+growth)))
	memory, err := b.Budget.Reserve(size)
	if err != nil {
		return err
	}
	data := make([]byte, len(b.data), int(size))
	copy(data, b.data)
	if b.WipeOnRelease {
		clear(b.data)
	}
	b.data = data
	b.memory.Close()
	b.memory = memory
	return nil
}

func (b *Buffer) Write(p []byte) (int, error) {
	if err := b.Grow(len(p)); err != nil {
		return 0, err
	}
	b.data = append(b.data, p...)
	return len(p), nil
}

// View transfers storage without copying. The buffer can then be reused.
func (b *Buffer) View() *View {
	v := newView(b.data, b.memory, b.Budget)
	v.data.wipeOnRelease = b.WipeOnRelease
	b.data, b.memory = nil, Reservation{}
	return v
}

func (b *Buffer) Close() {
	if b.WipeOnRelease {
		clear(b.data)
	}
	b.memory.Close()
	b.data, b.memory = nil, Reservation{}
}

// Read consumes at most limit+1 bytes to detect overflow. Except for invalid
// arguments, it returns a view even on error: the view contains every consumed
// byte, allowing the caller to replay a prefix followed by the unread source.
// Always close the returned view, including on errors. Read never closes r.
func Read(r io.Reader, limit int64, budget *Budget) (*View, error) {
	return read(r, limit, budget, true)
}

// ReadComplete returns the complete input or an error with no view. It can
// consume a byte before a failed growth because callers discard partial input.
func ReadComplete(r io.Reader, limit int64, budget *Budget) (*View, error) {
	return read(r, limit, budget, false)
}

func read(r io.Reader, limit int64, budget *Budget, replay bool) (*View, error) {
	if limit <= 0 || limit >= int64(math.MaxInt) {
		return nil, ErrInvalidLimit
	}
	if budget == nil {
		return nil, ErrBudgetRequired
	}
	capacityLimit := limit
	if replay {
		capacityLimit++
	}
	b := Buffer{Budget: budget, Limit: capacityLimit}
	fail := func(err error) (*View, error) {
		if replay {
			return b.View(), err
		}
		b.Close()
		return nil, err
	}
	var probe []byte
	for {
		if len(b.data) == cap(b.data) {
			if !replay && len(b.data) != 0 {
				// A full allocation may already contain the whole input.
				if probe == nil {
					probe = make([]byte, 1)
				}
				n, err := r.Read(probe)
				if err != nil && err != io.EOF {
					return fail(err)
				}
				if n > 0 {
					if _, err := b.Write(probe[:n]); err != nil {
						return fail(err)
					}
				}
				if err == io.EOF {
					return b.View(), nil
				}
				continue
			}
			if err := b.Grow(1); err != nil {
				return fail(err)
			}
		}
		n, err := r.Read(b.data[len(b.data):cap(b.data)])
		b.data = b.data[:len(b.data)+n]
		if err != nil && err != io.EOF {
			return fail(err)
		}
		if int64(len(b.data)) > limit {
			return fail(ErrTooLarge)
		}
		if err != nil {
			if len(b.data) == 0 {
				b.Close()
				b.data = []byte{}
			}
			return b.View(), nil // EOF; any other read error was returned above.
		}
	}
}
