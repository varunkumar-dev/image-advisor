package engine

import (
	"strings"
	"testing"

	"github.com/varunkumar-dev/image-advisor/internal/model"
)

func TestReviewWhyWithRoundedComponents(t *testing.T) {
	prev := small("a", func(i *model.Image) { i.Platforms[0].PackageCount = 80 })
	for n := 81; n < 750; n++ {
		curr := small("b", func(i *model.Image) { i.Platforms[0].PackageCount = n })
		res := run(t, snap(prev, curr), model.Request{})
		if strings.Contains(res.Why, "because .") {
			t.Errorf("pkg counts %d and %d, breakdown %+v and %+v: %s", n-1, n, res.Pick.Breakdown, res.RunnersUp[0].Breakdown, res.Why)
			return
		}
		prev = curr
		prev.Tag = "a"
	}
}

func TestReviewIndependence(t *testing.T) {
	for _, pr := range []string{"security", "balanced", "size"} {
		var variants []model.Scored
		for _, libc := range []string{"glibc", "musl"} {
			for j, score := range []float64{86.9, 87, 87.1, 89.9, 90, 90.1, 92.9, 93, 93.1} {
				v := model.Scored{Score: score, Libc: libc, SizeMB: float64(20 + (j%2)*10)}
				if j%3 == 2 {
					v.Vulns.KnownExploited = []string{"CVE-2026-1000"}
				}
				variants = append(variants, v)
			}
		}
		checks := 0
		for _, a := range variants {
			for _, b := range variants {
				for _, c := range variants {
					a.Image = "a"
					b.Image = "b"
					c.Image = "c"
					first := rank([]model.Scored{a, b}, pr)[0]
					triple := rank([]model.Scored{c, b, a}, pr)
					if triple[0].Image == "c" {
						triple = triple[1:]
					}
					if first.Image != triple[0].Image {
						t.Fatalf("%+v vs %+v changed when adding %+v", a, b, c)
					}
					checks++
				}
			}
		}
		t.Logf("%s %d triples", pr, checks)
	}
}
