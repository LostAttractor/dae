// SPDX-License-Identifier: AGPL-3.0-only

package membuffer

// FillExact reserves and allocates size bytes before calling fill once.
// fill must write all bytes and must not retain the slice. On error the
// reservation is released and no view is returned.
func FillExact(size int, budget *Budget, fill func([]byte) error) (view *View, err error) {
	if size < 0 {
		return nil, ErrInvalidLimit
	}
	if budget == nil {
		return nil, ErrBudgetRequired
	}
	memory, err := budget.Reserve(int64(size))
	if err != nil {
		return nil, err
	}
	defer func() {
		if view == nil {
			memory.Close()
		}
	}()
	data := make([]byte, size)
	if err := fill(data); err != nil {
		return nil, err
	}
	return newView(data, memory, budget), nil
}
