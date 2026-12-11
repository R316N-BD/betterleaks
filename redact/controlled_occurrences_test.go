package redact

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/betterleaks/betterleaks/v2/scan"
)

func BenchmarkControlledOccurrences(b *testing.B) {
	for _, count := range []int{1, 2, 4, 5, 8, 16, 32, 64, 256} {
		var input strings.Builder
		var seed []scan.SpanValue
		for i := range count {
			value := fmt.Sprintf("synthetic%06d", i)
			input.WriteString("key=")
			start := input.Len()
			input.WriteString(value)
			seed = append(seed, scan.SpanValue{Span: scan.Span{Start: start, End: input.Len()}, Value: value})
			input.WriteByte('\n')
		}
		for range 16 {
			for i := range count {
				fmt.Fprintf(&input, "copy synthetic%06d\n", i)
			}
		}
		raw := input.String()
		ctx := context.Background()
		normalize := func(v []scan.SpanValue) []scan.SpanValue {
			slices.SortFunc(v, func(a, b scan.SpanValue) int {
				if a.Start != b.Start {
					return a.Start - b.Start
				}
				return a.End - b.End
			})
			return v
		}
		want, err := expandOccurrencesThreshold(ctx, raw, slices.Clone(seed), count)
		if err != nil {
			b.Fatal(err)
		}
		if len(want) != count*18 {
			b.Fatalf("unexpected match count: %d", len(want))
		}
		want = normalize(want)
		for _, strategy := range []struct {
			name string
			threshold int
		}{{"literal", count}, {"aho", 0}, {"adaptive", 4}} {
			got, err := expandOccurrencesThreshold(ctx, raw, slices.Clone(seed), strategy.threshold)
			if err != nil || !slices.EqualFunc(normalize(got), want, func(a, b scan.SpanValue) bool {
				return a.Span == b.Span && a.Value == b.Value
			}) {
				b.Fatalf("strategy %s differs: %v", strategy.name, err)
			}
			b.Run(fmt.Sprintf("values=%d/%s", count, strategy.name), func(b *testing.B) {
				b.ReportAllocs()
				b.SetBytes(int64(len(raw)))
				for b.Loop() {
					if _, err := expandOccurrencesThreshold(ctx, raw, slices.Clone(seed), strategy.threshold); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
