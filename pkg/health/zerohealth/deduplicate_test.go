package zerohealth_test

import (
	"errors"
	"testing"

	"go.uber.org/mock/gomock"

	"github.com/pomerium/pomerium/pkg/health/zerohealth"
)

//go:generate go run go.uber.org/mock/mockgen -package zerohealth_test -destination provider_mock_test.go github.com/pomerium/pomerium/pkg/health/zerohealth Provider

func TestDeduplicate(t *testing.T) {
	t.Parallel()

	p1 := NewMockProvider(gomock.NewController(t))
	dp := zerohealth.NewDeduplicator()
	dp.SetProvider(p1)

	check1, check2, check3 := zerohealth.Check("check-1"), zerohealth.Check("check-2"), zerohealth.Check("check-3")
	p1.EXPECT().ReportOK(check1).Times(1)
	p1.EXPECT().ReportOK(check2).Times(1)
	p1.EXPECT().ReportError(check3, errors.New("error-3")).Times(1)
	dp.ReportOK(check1)
	dp.ReportOK(check2)
	dp.ReportOK(check1)
	dp.ReportError(check3, errors.New("error-3"))

	p1.EXPECT().ReportError(check1, errors.New("error")).Times(1)
	dp.ReportError(check1, errors.New("error"))
	dp.ReportError(check1, errors.New("error"))

	p1.EXPECT().ReportOK(check1).Times(1)
	dp.ReportOK(check1)

	p1.EXPECT().ReportOK(check1, zerohealth.StrAttr("k1", "v1")).Times(2)
	p1.EXPECT().ReportOK(check1, zerohealth.StrAttr("k1", "v2")).Times(1)
	dp.ReportOK(check1, zerohealth.StrAttr("k1", "v1"))
	dp.ReportOK(check1, zerohealth.StrAttr("k1", "v2"))
	dp.ReportOK(check1, zerohealth.StrAttr("k1", "v1"))

	// after setting new provider, current state should be reported
	p2 := NewMockProvider(gomock.NewController(t))
	p2.EXPECT().ReportOK(check1, zerohealth.StrAttr("k1", "v1")).Times(1)
	p2.EXPECT().ReportOK(check2).Times(1)
	p2.EXPECT().ReportError(check3, errors.New("error-3")).Times(1)
	dp.SetProvider(p2)
}

func TestDefault(t *testing.T) {
	t.Parallel()

	p := NewMockProvider(gomock.NewController(t))
	zerohealth.SetProvider(p)

	check1 := zerohealth.Check("check-1")
	p.EXPECT().ReportOK(check1).Times(1)
	zerohealth.ReportOK(check1)

	zerohealth.SetProvider(nil)
	zerohealth.ReportOK(check1)
}
