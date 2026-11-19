package bbr

import "testing"

func TestWindowedFilterClear(t *testing.T) {
	filter := NewWindowedFilter(8, MaxFilter[int])
	filter.Update(10, 1)
	filter.Update(9, 4)
	filter.Update(8, 6)
	filter.Clear()
	for i, estimate := range filter.estimates {
		if estimate.sample != 0 || estimate.time != 0 {
			t.Fatalf("estimate %d remains after Clear: %+v", i, estimate)
		}
	}
	filter.Update(1, 7)
	if got := filter.GetBest(); got != 1 {
		t.Fatalf("best after updating a cleared filter = %d, want 1", got)
	}
}

func BenchmarkWindowedFilterClear(b *testing.B) {
	filter := NewWindowedFilter(8, MaxFilter[int])
	b.ReportAllocs()
	for b.Loop() {
		filter.Reset(10, 1)
		filter.Clear()
	}
}
