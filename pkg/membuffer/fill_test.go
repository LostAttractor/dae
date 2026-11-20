// SPDX-License-Identifier: AGPL-3.0-only

package membuffer

import (
	"errors"
	"testing"
)

func TestFillExactBudget(t *testing.T) {
	failure := errors.New("fill failed")
	for _, test := range []struct {
		name         string
		size         int
		fillErr, err error
		call         bool
	}{
		{name: "full", size: 3, call: true},
		{name: "empty", call: true},
		{name: "failure", size: 3, fillErr: failure, err: failure, call: true},
		{name: "denied", size: 4, err: ErrBudgetExhausted},
		{name: "invalid", size: -1, err: ErrInvalidLimit},
	} {
		t.Run(test.name, func(t *testing.T) {
			budget := NewBudget(3)
			calls := 0
			view, err := FillExact(test.size, budget, func(data []byte) error {
				calls++
				if len(data) != test.size || budget.Status().Used != int64(test.size) {
					t.Fatal(len(data), budget.Status())
				}
				copy(data, "abc")
				return test.fillErr
			})
			if !errors.Is(err, test.err) || calls > 1 || (calls == 1) != test.call {
				t.Fatal(view, err, calls)
			}
			if err == nil {
				if view == nil || string(view.Bytes()) != "abc"[:test.size] || budget.Status().Used != int64(test.size) {
					t.Fatal(view, budget.Status())
				}
				view.Close()
			} else if view != nil {
				t.Fatal("failed fill returned a view")
			}
			if budget.Status().Used != 0 {
				t.Fatal(budget.Status())
			}
		})
	}
}
