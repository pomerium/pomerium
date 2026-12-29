package httputil

import (
	"net/http"

	csrf "filippo.io/csrf/gorilla"
	"github.com/gorilla/mux"

	"github.com/pomerium/pomerium/pkg/endpoints"
)

// NewRouter returns a new router instance.
func NewRouter() *mux.Router {
	return mux.NewRouter()
}

// CSRFFailureHandler sets a HTTP 403 Forbidden status and writes the
// CSRF failure reason to the response.
func CSRFFailureHandler(_ http.ResponseWriter, r *http.Request) error {
	if err := csrf.FailureReason(r); err != nil {
		return NewError(http.StatusBadRequest, csrf.FailureReason(r))
	}
	return nil
}

// DashboardSubrouter returns the .pomerium sub router.
func DashboardSubrouter(parent *mux.Router) *mux.Router {
	return parent.PathPrefix(endpoints.PathPomeriumDashboard).Subrouter()
}
