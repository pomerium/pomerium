package reconciler

import (
	"github.com/pomerium/pomerium/pkg/health/zerohealth"
)

func (c *service) ReportBundleAppliedSuccess(
	bundleID string,
	metadata map[string]string,
) {
	var attr []zerohealth.Attr
	for k, v := range metadata {
		attr = append(attr, zerohealth.StrAttr(k, v))
	}
	zerohealth.ReportOK(zerohealth.ZeroResourceBundle(bundleID), attr...)
}

func (c *service) ReportBundleAppliedFailure(
	bundleID string,
	err error,
) {
	zerohealth.ReportError(zerohealth.ZeroResourceBundle(bundleID), err)
}
